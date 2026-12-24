#include "config.h"
#include <assert.h>
#include <bitcoin/block.h>
#include <bitcoin/tx.h>
#include <ccan/mem/mem.h>
#include <ccan/str/hex/hex.h>
#include <common/utils.h>

/* Sets *cursor to NULL and returns NULL when a pull fails. */
static const u8 *pull(const u8 **cursor, size_t *max, void *copy, size_t n)
{
	const u8 *p = *cursor;

	if (!p || *max < n) {
		*cursor = NULL;
		*max = 0;
		/* Just make sure we don't leak uninitialized mem! */
		if (copy)
			memset(copy, 0, n);
		return NULL;
	}
	*cursor += n;
	*max -= n;
	if (copy)
		memcpy(copy, p, n);
	return memcheck(p, n);
}

static u32 pull_le32(const u8 **cursor, size_t *max)
{
	le32 ret;

	if (!pull(cursor, max, &ret, sizeof(ret)))
		return 0;
	return le32_to_cpu(ret);
}

static u64 pull_varint(const u8 **cursor, size_t *max)
{
	u64 ret;
	size_t len;

	if (!*cursor) {
		*max = 0;
		return 0;
	}
	len = varint_get(*cursor, *max, &ret);
	if (len == 0) {
		*cursor = NULL;
		*max = 0;
		return 0;
	}
	pull(cursor, max, NULL, len);
	return ret;
}


static void sha256_varint(struct sha256_ctx *ctx, u64 val)
{
	u8 vt[VARINT_MAX_LEN];
	size_t vtlen;
	vtlen = varint_put(vt, val);
	sha256_update(ctx, vt, vtlen);
}

static bool pull_and_hash(const u8 **cursor, size_t *len,
			  struct sha256_ctx *shactx, u64 n)
{
	const u8 *chunk;

	if (!*cursor || n > *len) {
		*cursor = NULL;
		*len = 0;
		return false;
	}
	chunk = pull(cursor, len, NULL, n);
	if (!chunk)
		return false;
	sha256_update(shactx, chunk, n);
	return true;
}

static void bitcoin_block_pull_dynafed_params(const u8 **cursor, size_t *len, struct sha256_ctx *shactx)
{
	u8 type;
	u64 l1, l2;
	if (!pull(cursor, len, &type, 1))
		return;
	sha256_update(shactx, &type, 1);
	switch ((enum dynafed_params_type)type) {
	case DYNAFED_PARAMS_NULL:
		break;
	case DYNAFED_PARAMS_COMPACT:
		/* "scriptPubKey" used for block signing */
		l1 = pull_varint(cursor, len);
		if (!*cursor)
			return;
		sha256_varint(shactx, l1);
		if (!pull_and_hash(cursor, len, shactx, l1))
			return;

		/* signblock_witness_limit */
		if (!pull_and_hash(cursor, len, shactx, 4))
			return;

		/* Skip elided_root */
		if (!pull_and_hash(cursor, len, shactx, 32))
			return;
		break;

	case DYNAFED_PARAMS_FULL:
		/* "scriptPubKey" used for block signing */
		l1 = pull_varint(cursor, len);
		if (!*cursor)
			return;
		sha256_varint(shactx, l1);
		if (!pull_and_hash(cursor, len, shactx, l1))
			return;

		/* signblock_witness_limit */
		if (!pull_and_hash(cursor, len, shactx, 4))
			return;

		/* fedpeg_program */
		l1 = pull_varint(cursor, len);
		if (!*cursor)
			return;
		sha256_varint(shactx, l1);
		if (!pull_and_hash(cursor, len, shactx, l1))
			return;

		/* fedpegscript */
		l1 = pull_varint(cursor, len);
		if (!*cursor)
			return;
		sha256_varint(shactx, l1);
		if (!pull_and_hash(cursor, len, shactx, l1))
			return;

		/* extension space */
		l2 = pull_varint(cursor, len);
		if (!*cursor || l2 > *len) {
			*cursor = NULL;
			*len = 0;
			return;
		}
		sha256_varint(shactx, l2);
		for (size_t i = 0; i < l2; i++) {
			l1 = pull_varint(cursor, len);
			if (!*cursor)
				return;
			sha256_varint(shactx, l1);
			if (!pull_and_hash(cursor, len, shactx, l1))
				return;
		}
		break;

	default:
		*cursor = NULL;
		*len = 0;
		return;
	}
}

static void bitcoin_block_pull_dynafed_details(const u8 **cursor, size_t *len, struct sha256_ctx *shactx)
{
	bitcoin_block_pull_dynafed_params(cursor, len, shactx);
	bitcoin_block_pull_dynafed_params(cursor, len, shactx);

	/* Consume the signblock_witness */
	u64 numwitnesses = pull_varint(cursor, len);
	if (!*cursor || numwitnesses > *len) {
		*cursor = NULL;
		*len = 0;
		return;
	}
	for (size_t i = 0; i < numwitnesses; i++) {
		u64 witsize = pull_varint(cursor, len);
		if (!*cursor || witsize > *len || !pull(cursor, len, NULL, witsize)) {
			*cursor = NULL;
			*len = 0;
			return;
		}
	}
}

/* Encoding is <blockhdr> <varint-num-txs> <tx>... */
struct bitcoin_block *
bitcoin_block_from_hex(const tal_t *ctx, const struct chainparams *chainparams,
		       const char *hex, size_t hexlen)
{
	struct bitcoin_block *b;
	u8 *linear_tx;
	const u8 *p;
	size_t len, i, num;
	u64 templen;
	struct sha256_ctx shactx;
	bool is_dynafed;
	u32 height;

	if (hexlen && hex[hexlen-1] == '\n')
		hexlen--;

	/* Set up the block for success. */
	b = tal(ctx, struct bitcoin_block);

	/* De-hex the array. Parent on b so every failure path frees it too,
	 * and allocate one trailing zero sentinel byte: libwally's analyze_tx()
	 * peeks *p in ensure_varint()/ensure_commitment() before checking
	 * end - p, which otherwise reads 1 byte past the end on truncated
	 * transactions. */
	len = hex_data_size(hexlen);
	p = linear_tx = tal_arr(b, u8, len + 1);
	if (!hex_decode(hex, hexlen, linear_tx, len))
		return tal_free(b);
	linear_tx[len] = 0;

	sha256_init(&shactx);

	b->hdr.version = pull_le32(&p, &len);
	sha256_le32(&shactx, b->hdr.version);

	pull(&p, &len, &b->hdr.prev_hash, sizeof(b->hdr.prev_hash));
	sha256_update(&shactx, &b->hdr.prev_hash, sizeof(b->hdr.prev_hash));

	pull(&p, &len, &b->hdr.merkle_hash, sizeof(b->hdr.merkle_hash));
	sha256_update(&shactx, &b->hdr.merkle_hash, sizeof(b->hdr.merkle_hash));

	b->hdr.timestamp = pull_le32(&p, &len);
	sha256_le32(&shactx, b->hdr.timestamp);

	/* SEQUENTIA: 0 unless this is an anchored header (set below). */
	b->hdr.anchor_height = 0;

	if (is_elements(chainparams)) {
		/* A dynafed block is signalled by setting the MSB of the version. */
		is_dynafed = (b->hdr.version >> 31 == 1);

		/* elements_header.height */
		height = pull_le32(&p, &len);
		sha256_le32(&shactx, height);

		/* SEQUENTIA: the anchored block header commits the Bitcoin
		 * anchor (u32 height + 32-byte hash) after block_height and
		 * before the block proof, under SER_GETHASH.  Verified against
		 * live testnet block 1000 (see doc/sequentia-fork.md and
		 * tests/sequentia/verify_block_parse.py). */
		if (chainparams->has_anchor_header) {
			u8 anchor_hash[32];
			u32 anchor_height = pull_le32(&p, &len);
			sha256_le32(&shactx, anchor_height);
			pull(&p, &len, anchor_hash, sizeof(anchor_hash));
			sha256_update(&shactx, anchor_hash, sizeof(anchor_hash));
			/* Retain for the two-stage SCID rule (spec 6.2). */
			b->hdr.anchor_height = anchor_height;
		}

		if (is_dynafed) {
			bitcoin_block_pull_dynafed_details(&p, &len, &shactx);
		} else {
			/* elements_header.challenge */
			templen = pull_varint(&p, &len);
			if (!p)
				return tal_free(b);
			sha256_varint(&shactx, templen);
			if (!pull_and_hash(&p, &len, &shactx, templen))
				return tal_free(b);

			/* elements_header.solution. Not hashed since it'd be
			 * a circular dependency. */
			templen = pull_varint(&p, &len);
			if (!p || templen > len || !pull(&p, &len, NULL, templen))
				return tal_free(b);

			/* SEQUENTIA: from pos_finality_height onward,
			 * CBlockHeader serializes proof.pos_witness
			 * (canonical CompactSize 0 or 114 bytes) immediately
			 * after proof.solution, excluded from SER_GETHASH. */
			if (chainparams->pos_finality_height
			    && height >= chainparams->pos_finality_height) {
				const u8 *wit_start = p;
				templen = pull_varint(&p, &len);
				if (!p || p - wit_start != 1
				    || (templen != 0 && templen != 114)
				    || !pull(&p, &len, NULL, templen))
					return tal_free(b);
			}
		}

	} else {
		b->hdr.target = pull_le32(&p, &len);
		sha256_le32(&shactx, b->hdr.target);

		b->hdr.nonce = pull_le32(&p, &len);
		sha256_le32(&shactx, b->hdr.nonce);
	}
	if (!p)
		return tal_free(b);

	sha256_double_done(&shactx, &b->hdr.hash.shad);

	templen = pull_varint(&p, &len);
	/* Every serialized transaction is at least 10 bytes (4-byte version,
	 * input/output counts, 4-byte locktime), so a count exceeding len / 10
	 * cannot be valid; reject before allocating. */
	if (!p || templen > len / 10)
		return tal_free(b);
	num = templen;
	b->tx = tal_arr(b, struct bitcoin_tx *, num);
	b->txids = tal_arr(b, struct bitcoin_txid, num);
	for (i = 0; i < num; i++) {
		b->tx[i] = pull_bitcoin_tx_only(b->tx, &p, &len);
		if (!b->tx[i])
			return tal_free(b);
		b->tx[i]->chainparams = chainparams;
		bitcoin_txid(b->tx[i], &b->txids[i]);
	}

	/* We should end up not overrunning, nor have extra */
	if (!p || len)
		return tal_free(b);

	tal_free(linear_tx);
	return b;
}

void bitcoin_block_blkid(const struct bitcoin_block *b,
			 struct bitcoin_blkid *out)
{
	*out = b->hdr.hash;
}

bool bitcoin_blkid_from_hex(const char *hexstr, size_t hexstr_len,
			   struct bitcoin_blkid *blkid)
{
	if (!hex_decode(hexstr, hexstr_len, blkid, sizeof(*blkid)))
		return false;
	reverse_bytes(blkid->shad.sha.u.u8, sizeof(blkid->shad.sha.u.u8));
	return true;
}

bool bitcoin_blkid_to_hex(const struct bitcoin_blkid *blkid,
			 char *hexstr, size_t hexstr_len)
{
	struct sha256_double rev = blkid->shad;
	reverse_bytes(rev.sha.u.u8, sizeof(rev.sha.u.u8));
	return hex_encode(&rev, sizeof(rev), hexstr, hexstr_len);
}

char *fmt_bitcoin_blkid(const tal_t *ctx, const struct bitcoin_blkid *blkid)
{
	char *hexstr = tal_arr(ctx, char, hex_str_size(sizeof(*blkid)));

	bitcoin_blkid_to_hex(blkid, hexstr, hex_str_size(sizeof(*blkid)));
	return hexstr;
}

void fromwire_bitcoin_blkid(const u8 **cursor, size_t *max,
			    struct bitcoin_blkid *blkid)
{
	fromwire_sha256_double(cursor, max, &blkid->shad);
}

void towire_bitcoin_blkid(u8 **pptr, const struct bitcoin_blkid *blkid)
{
	towire_sha256_double(pptr, &blkid->shad);
}


void towire_chainparams(u8 **cursor, const struct chainparams *chainparams)
{
	towire_bitcoin_blkid(cursor, &chainparams->genesis_blockhash);
}

void fromwire_chainparams(const u8 **cursor, size_t *max,
			  const struct chainparams **chainparams)
{
	struct bitcoin_blkid genesis;
	fromwire_bitcoin_blkid(cursor, max, &genesis);
	*chainparams = chainparams_by_chainhash(&genesis);
}
