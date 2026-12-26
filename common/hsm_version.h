#ifndef LIGHTNING_COMMON_HSM_VERSION_H
#define LIGHTNING_COMMON_HSM_VERSION_H
#include "config.h"

/* We give a maximum and minimum compatibility version to HSM, to allow
 * some API adaptation. */

/* wire/hsmd_wire.csv contents by version:
 * v1: 409cffa355ab6cc76bd298910adca9936a68223267ddc4815ba16aeac5d0acc3
 * v2: dd89bf9323dff42200003fb864abb6608f3aa645b636fdae3ec81d804ac05196
 * v3: edd3d288fc88a5470adc2f99abcbfe4d4af29fae0c7a80b4226f28810a815524
 * v3 without v1: 3f813898f7de490e9126ab817e1c9a29af79c0413d5e37068acedce3ea7b5429
 * v4: 41a730986c51b930e2d8d12b3169d24966c2004e08d424bdda310edbbde5ba70
 * v4 with check_pubkey: 48b3992745aa3c6ab6ce5cdaee9082cb7d70017f523d322015e9710bf49fd193
 * v4 with sign_any_penalty_to_us: ead7963185194a515d1f14d2c44401392575299d68ce9a13d8a12baff3cf4f35
 * v4 with sign_anchorspend: 8a30722e38b56e82af566b9629ff18da01fcebd1e80ec67f04d8b3a2fa66d81c
 * v4 with sign_htlc_tx_mingle: b9247e75d41ee1b3fc2f7db0bac8f4e92d544ab2f017d430ae3a000589c384e5
 * v4 with splicing: 06f21012936f825913af289fa81af1512c9ada1cb97c611698975a8fd287edbb
 * v4 with capabilities called permissions: 7c5bf8ec7cf30302740db85260a9d1ac2c5b0323a2376c28df6b611831f91655
 * v4 with renaming of channel_ready to setup_channel: 60b92a0930b631cc77df564cb9235e6cb220f4337a2bb00e5153145e0bf8c80e
 * v4 with buried outpoint check: f44fae666895cab0347b3de7c245267c71cc7de834827b83e286e86318c08aec
 * v4 with forget_channel: d87c6934ea188f92785d38d7cd0b13ed7f76aa7417f3200baf0c7b5aa832fe29
 * v5 with hsmd_revoke_commitment_tx: 5742538f87ef5d5bf55b66dc19e52c8683cfeb1b887d3e64ba530ba9a4d8e638
 * v5 with sign_any_cannouncement: 5fdb9068c43a21887dc03f7dce410d2e3eeff6277f0d49b4fc56595a798fd4a4
 * v5 drop init v2: 5024454532fe5a78bb7558000cb344190888b9915360d3d56ddca22eaba9b872
 * v5 with dev_preinit: b93e18534a468a4aa9f7015db42e9c363c32aeee5f9146b36dc953ebbdc3d33c
 * v5 with preapprove_check: 0ed6dd4ea2c02b67c51b1420b3d07ab2227a4c06ce7e2942d946967687e9baf7
 * v6 no secret from get_per_commitment_point: 0cad1790beb3473d64355f4cb4f64daa80c28c8a241998b7ef0223385d7ffff9
 * v6 with sign_bolt12_2 (tweak using node id): 8fcb731279a10af3f95aeb8be1da6b2ced76a1984afa18c5f46a03515d70ea0e
 * v6 with dev_warn_on_overgrind: a273b68e19336073e551c01a78bcd1e1f8cc510da7d0dde3afc45e249f9830cc
 * v6 with bip137_sign_message: 4bfe28b02e92aae276b8eca2228e32f32d5dee8d5381639e7364939fa2fa1370
 * v6 with hsm_passphrase changes: c646d557d7561dd885df3cad5b99c82895cda4b040699f3853980ec61b2873fa
 * v6 with hsm_secret struct cleanup: 06c56396fe42f4f47911d7f865dd0004d264fc1348f89547743755b6b33fec90
 * v6 with hsm_secret_type TLV: 7bb5deb2367482feb084d304ee14b2373d42910ad56484fbf47614dbb3d4cb74
 * v6 with bip86_base in TLV: 6bb6e6ee256f22a6fb41856c90feebde3065a9074e79a46731e453a932be83f0
 * v6 with hsmd_sign_local_htlc_tx removed: 0e28ca3699196cf9d26d38f8f621d1bf68c76cf5e2cdc1f4157a6937b02dc2f6
 * v6 with sign_commitment_tx_refused (Sequentia hsmd proxy): 5672f896e39766d6fc91903b9fb9b0b48a0ff93abb7ec0448bcca2f9078685a9
 * v6 with setup_channel dust limits and reserves (Sequentia, a TLV): e5b9838099bb644ba32fdc2e616b7170e07cc1908a688e108f4788efb1365391
 * v6 with sign_tcov_* (Sequentia taproot-covenant channels): 06bae93b28b6489b83a1ee2a358332a8554bc2ac6583b732c5874e3ba963828e
 * v6 with tcov_htlc_locks (Sequentia point locks): d04dad9498fb8db4f6978f7ce4cc675a870976a6698f5d4aa0e17ab2ea44f25c
 * v6 with credit notes (Sequentia provider-signed credit): 12ad766083ec58c222bfc509d619f8eb6659ccdf2c06a1c3a1f821605a692444
 * v6 with sign_sym_* (Sequentia symmetric channels): 0fe54c3ab13d8fd2a71715aac9bee34815e8a72d658382d77f235fb2b7d1ccbc
 * v6 with sign_sym_lanes_state (Sequentia several assets per channel): 87fa4c38733589532bfbc4a10d870a225b64f9b1b0315b3289c78071fb6ea1cb
 * v6 with sign_mutual_close_lanes_tx (Sequentia several assets per channel): 972fba6378bbe3683da26bb5b1363267a7d84780ca8755b3cdcfd14cf8ea380b
 * v6 with approve_sym_swap and the lanes of a state's HTLCs (Sequentia several assets per channel): 3c9d619aef1da10a4642a263875dd77f55eb375c35ddf8afa578c414fa0dc87f
 * v6 with the settle-clock kickoff and states (Sequentia symmetric channels): d3215dfd7c25d306217e1b7eb73d79d1b3693163a876c3365ac3b82ae4edb6a6
 * v6 with the settle clock's funding check (Sequentia symmetric channels): 92653459a94fce1671f85b6e0118a2e8e32be0ba10de5aa887075a07d8a1ac50
 * v6 with the lanes funding check (Sequentia several assets per channel): 0b2edc893bacd4da16bc0571cf4be901a3517bfc0ffc4c680e57266f055e4652
 */
#define HSM_MIN_VERSION 5
#define HSM_MAX_VERSION 6
#endif /* LIGHTNING_COMMON_HSM_VERSION_H */
