"""Focused catalogue compatibility tests; no native process, database or proof claim."""
from __future__ import annotations

import hashlib
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import legacy_native_protocol as legacy
import native_data_contracts as data
import owned_native_inputs as owned
import scoped_native_runtime as runtime

REFERENCE = json.loads(
    "{\n  \"schema\": \"IMMUTABLE_CANONICAL_RUNTIME_V3_REFERENCE_V1\",\n  \"canonical_runtime_sha256\": \"598aefc48579c9815e35bce2ebe0ead54dd4984a8a3447d08c4845574869a1ae\",\n  \"V2_PINS\": {\n    \"asset_math_io.py\": \"b7063bcc89cf3d15434fc5dc3fbba8ca80893226ff8e7937311af64d4118cff6\",\n    \"bounded_paid_input_batch_r122.py\": \"3f819d4e2fbddecbeb7c8d3c0e45e5912ce47ad6f7af57c36541f2b6f2c2b6f6\",\n    \"bounded_paid_input_batch_r126.py\": \"d6d361086dae66b69703ecdad6f715544da35fdc27d7b71868876191b140e5cf\",\n    \"build_resources.py\": \"0f7d3728f2e311706fd581f0181f30f870aa48266a5acd58411db152560ef3ab\",\n    \"fresh_artifact.py\": \"8fa65de64143710733e49fccf99b9dbf766db47a4dc6f007fae367202423b168\",\n    \"fresh_full_tree.py\": \"e7f3987e1dd536030ca7112ccc1d7a2ecc8a409359b50689299a0be9a95d022f\",\n    \"frontier_authority.py\": \"b5f70ae5eb83c82758d6776edc42246a2e9cce3390381348571ff2e8f0165abb\",\n    \"p02_four_parent_publication_r12121.py\": \"01c4b9de23c21c6619b0e461bdfb271c438fb748c6fd5456e8aef0122bca32c1\",\n    \"p02_four_parent_runner_r12121.py\": \"84e6bd5287e0422b12624899bf7649133920996092726c6221e9c8ef0e08087a\",\n    \"paid_batch_binding_r126.py\": \"536ae7f3889081dbca1f1ae871bdcf4507aee9ba4069ea630a67f2c78ec69045\",\n    \"performance_resource_scheduling_r122.py\": \"1fcb87135ae2a7b8f1480f4e8ccb083bc2cc102f8a03733ca3decc0e19d87411\",\n    \"science_native_grant_r131.py\": \"59d62e1ec9beaf1d146f5af02daf2a09cfe96d0e91eba84438118984cb400d8c\",\n    \"scoped_four_parent_r12.py\": \"fe54415ea460feed6ca3a68d20a829d3f63a33306a2d47b457027ea5cf9d3b80\",\n    \"scoped_l4_cold_map_r123.py\": \"0d342a1a2f9522029d9d8ec5dfbb251f7b565fa34fb8e7fe069245a483853e64\",\n    \"scoped_l4_resource_owner_r126.py\": \"532e08b9bc6e43c6a30dcbaa7992155163c26d5e12ff3a90b92b744061721293\",\n    \"scoped_leaf_producer_r12.py\": \"c9b9ea7652f245ffcb72aff15acd79e8932b4a2ee3386c1d0a6b1e0244887e35\",\n    \"scoped_leaf_producer_r126.py\": \"352217919a277acd4d79367b8f4f5e3420c4121a6432e0d62add7d665ebef751\",\n    \"scoped_ordinary_record_inputs_r122.py\": \"0a322e25b916f9f0161e8a17a28f0bf86005cce3b05ce85022506bae9760cd92\",\n    \"scoped_paid_windows_change_bindings_r12.py\": \"c595bf8d2bea70258dfc1f46380d6bce1f59f53828fe01c17b0f3f7aa7bb8fba\",\n    \"scoped_parent_setup_r12.py\": \"b5f50c1c0fd6c4e2c2c5a933d6e7edad0a73684a825f2974fa56c7c7c35bc03c\",\n    \"scoped_publication_parent_inputs_r122.py\": \"4e6c8ee040de343591e09670a110b72a05693fcef40f57dac64bb10a984eb303\",\n    \"scoped_publication_setup_read_r122.py\": \"c673c42e3f21e592dcf3cca1545ef5eeaf8013bd95ae2eb9f350b709b3fb856a\",\n    \"stage_policy.py\": \"d22fd42a6742aedf6fa35f03ad238ecdddd27cf52dc11fa508549aef6cc128d6\",\n    \"theorem_tree_leaf.py\": \"e763dc4ff8c5ed3b38d0961b2b00bdd5e9eaba056484b44a5cad0a276fa661cb\"\n  },\n  \"HISTORICAL_RECEIPT_PINS\": {\n    \"late_native_execution_r12.py\": \"20173baa1cf8f345373ab2e6259afd5b9f7b2e6b1b5c8a617e268cbaf70df81c\",\n    \"late_native_publication_r12.py\": \"2dd12735f44f52431a8484103c47fab2f46a70ce618e6ca5581c408a693afa28\",\n    \"failed_native_artifact_receipt_r12.py\": \"0021dbcb5b518e7a4b324acf2626e6ad14fd3bf72b987d80cb4d0c2b06163d20\"\n  },\n  \"CURRENT_PINS\": {\n    \"asset_math_io.py\": \"7ebe4b5f968791ae09580b81984f9eb7c9769263a94e212cfdf93352aff34604\",\n    \"bounded_paid_input_batch_r122.py\": \"3f819d4e2fbddecbeb7c8d3c0e45e5912ce47ad6f7af57c36541f2b6f2c2b6f6\",\n    \"bounded_paid_input_batch_r126.py\": \"4de7d99858d3e1383523533a7b9dbfeb747ee39ba3520f368a6852209de0c2c1\",\n    \"build_intent_policy.py\": \"d44bcd07cc01447d871abf4eb13e0ecbff35a066ce7fde098bd2d518bc4930c7\",\n    \"build_resources.py\": \"f06076d66b5ea62d74ffcca94033cb58b243b8f6ac84b76d81b38809a2fb12da\",\n    \"build_scope_validation.py\": \"66fa130682eac5a72840f9679fb8b138491659566431fa562152b97f0ec0886a\",\n    \"failed_native_artifact_receipt_r12.py\": \"a27940c34f1008f4f96ed31f6e4e828e3f591140d25e6383e10032cde121560f\",\n    \"fresh_artifact.py\": \"711629749e3eb04fdef936fa2b685a23ae028380557d16a33e229bff8733cae6\",\n    \"fresh_full_tree.py\": \"e7f3987e1dd536030ca7112ccc1d7a2ecc8a409359b50689299a0be9a95d022f\",\n    \"frontier_authority.py\": \"b5f70ae5eb83c82758d6776edc42246a2e9cce3390381348571ff2e8f0165abb\",\n    \"late_native_execution_r12.py\": \"05bf4cefdcf2751e9f73b13fe211a078d26177372e623e4da83e17ac0d68a14e\",\n    \"late_native_publication_r12.py\": \"327329d6808fc61499a35bcc79ba601f62bb41150e1f61b057fe4859f0097982\",\n    \"native_grant_evidence.py\": \"057795f95e8a1753304fdf0bea345482cd9f049c58b63297dbfa7fd9b70ea874\",\n    \"native_module_contract.py\": \"82072cfbd6964a7f4ee129ce9b5ebcad6df8e0531c8fda199ab673910e166f56\",\n    \"native_parent_catalog.py\": \"02238fd249b757ebefc95c8be587e7055d2ce06bb5ea6bc3af8b02d6ff0a4766\",\n    \"native_publication_state.py\": \"f1df315cc686caa7c4cddfa6d07339d1d049678d4ffe022c2e153e01c0872ab1\",\n    \"native_recovery_commands.py\": \"441877f3f2a43d0738a77ae1e2ea5e48cae6da5b527fa498f582ba9f2c949777\",\n    \"native_subject_registry.py\": \"b6db260c687df687b01d037ba96abf553d4125468e30f09abc46262834deaeee\",\n    \"native_task_evidence.py\": \"5e7db08f9e1a8d05fe6096336c23e41449504ad523b80d46c091712b4d2fb1dd\",\n    \"ordinary_module_evidence.py\": \"51b7b6f852567f1dfcfdf6109815e379494f0a0e53f5e290ae44419e438ba137\",\n    \"p02_four_parent_publication_r12121.py\": \"4e3b232b7412d1da5c9d1228dbad32fe4c960328fe3cb9a45521398ef236288a\",\n    \"p02_four_parent_runner_r12121.py\": \"3fdc73766452fe99d86d42ff0c648ae7e550f82a708f5e1a0c7c32558389b899\",\n    \"paid_batch_binding_r126.py\": \"765f8607a93c8e0ead1e4c4edded6a99ffefb97b383ec7aa0b935b8f7e6b0e55\",\n    \"performance_resource_scheduling_r122.py\": \"1fcb87135ae2a7b8f1480f4e8ccb083bc2cc102f8a03733ca3decc0e19d87411\",\n    \"science_native_grant_r131.py\": \"59d62e1ec9beaf1d146f5af02daf2a09cfe96d0e91eba84438118984cb400d8c\",\n    \"science_native_registration_r131.py\": \"a727c718524c44c33c4f1aaf467372a240ca6b5f8796aa64292d1c5f9eb3854a\",\n    \"science_ordinary_history_r131.py\": \"ea0022bc692714979b41f39f17617f7f7a491c6910a02193ec73705714c94546\",\n    \"science_registration_inputs.py\": \"9181cb6ba9baed5ea25db010a1a449d21f508f255e5075cd1f31b832a5018cc7\",\n    \"scoped_four_parent_r12.py\": \"fe54415ea460feed6ca3a68d20a829d3f63a33306a2d47b457027ea5cf9d3b80\",\n    \"scoped_l4_cold_map_r123.py\": \"0d342a1a2f9522029d9d8ec5dfbb251f7b565fa34fb8e7fe069245a483853e64\",\n    \"scoped_l4_resource_owner_r126.py\": \"532e08b9bc6e43c6a30dcbaa7992155163c26d5e12ff3a90b92b744061721293\",\n    \"scoped_leaf_producer_r12.py\": \"0c0f882d29843ebf167da8faf2b0f31acee1ea92989e257e7378b5828372dfc4\",\n    \"scoped_leaf_producer_r126.py\": \"737134e9da82e19c48c5c0898ee2e424f2f8215b2bdbe889f67cb795f5527657\",\n    \"scoped_native_execution.py\": \"b40c33fe96cafa04185e197e6b78ebe6ac7ab74927af5fdc8e70cee2221fd392\",\n    \"scoped_ordinary_record_inputs_r122.py\": \"8b981326e1184557beb2df57461f8a7081f5412c817f4b5ecf1b1b617810f6f6\",\n    \"scoped_paid_windows_change_bindings_r12.py\": \"d48f611132eb7958286fe8c987bebb0c95b02ac9ed67c05a7855b66da33a9a9c\",\n    \"scoped_parent_setup_r12.py\": \"ca850a2442fdb779f6dba090773e7c72bb0696708c34e062ca546e30b6a15e83\",\n    \"scoped_publication_parent_inputs_r122.py\": \"7d5c71c077db983ba00c4e55098be2fd34e64bd7511fd5836587e1ef9061a841\",\n    \"scoped_publication_setup_read_r122.py\": \"080d9b16dff0fa87e73a03155a10ec9d8ebc6080f1a4715af5f1447cb663aee2\",\n    \"stage_policy.py\": \"eed537e7843d05d284ac7f28f23e4dacb835dea44789cbf3adfeab13638697de\",\n    \"task_admission_identity.py\": \"0a2933c68f8f906aa4f1e2b43e4ad22a61ea81acf2c074fa26944a22f13ad875\",\n    \"theorem_tree_leaf.py\": \"e763dc4ff8c5ed3b38d0961b2b00bdd5e9eaba056484b44a5cad0a276fa661cb\"\n  },\n  \"GROUPS\": {\n    \"L4_CORE\": [\n      \"scoped_leaf_producer_r12.py\",\n      \"bounded_paid_input_batch_r122.py\",\n      \"scoped_paid_windows_change_bindings_r12.py\"\n    ],\n    \"L4_OWNER\": [\n      \"scoped_leaf_producer_r12.py\",\n      \"bounded_paid_input_batch_r122.py\",\n      \"scoped_paid_windows_change_bindings_r12.py\",\n      \"scoped_l4_cold_map_r123.py\"\n    ],\n    \"R126\": [\n      \"bounded_paid_input_batch_r126.py\",\n      \"science_native_grant_r131.py\",\n      \"paid_batch_binding_r126.py\",\n      \"scoped_leaf_producer_r126.py\"\n    ]\n  },\n  \"V2_INPUTS\": [\n    \"tools/coordinator/scoped_native_runtime.py\",\n    \"tools/coordinator/direct_native_evidence.py\",\n    \"tools/coordinator/build_evidence_io.py\",\n    \"tools/coordinator/build_intent_policy.py\",\n    \"tools/coordinator/build_records.py\",\n    \"tools/coordinator/owned_native_records.py\",\n    \"tools/coordinator/legacy_native_protocol.py\",\n    \"tools/coordinator/legacy_native_evidence.py\",\n    \"tools/coordinator/bounded_paid_input_batch_r122.py\",\n    \"tools/coordinator/scoped_paid_windows_change_bindings_r12.py\",\n    \"tools/coordinator/scoped_publication_setup_read_r122.py\",\n    \"tools/coordinator/scoped_publication_parent_inputs_r122.py\",\n    \"tools/coordinator/scoped_ordinary_record_inputs_r122.py\",\n    \"tools/coordinator/performance_resource_scheduling_r122.py\",\n    \"tools/coordinator/stage_policy.py\"\n  ],\n  \"CURRENT_INPUTS\": [\n    \"tools/coordinator/scoped_native_runtime.py\",\n    \"tools/coordinator/direct_native_evidence.py\",\n    \"tools/coordinator/build_evidence_io.py\",\n    \"tools/coordinator/build_intent_policy.py\",\n    \"tools/coordinator/build_records.py\",\n    \"tools/coordinator/owned_native_records.py\",\n    \"tools/coordinator/legacy_native_protocol.py\",\n    \"tools/coordinator/legacy_native_evidence.py\",\n    \"tools/coordinator/bounded_paid_input_batch_r122.py\",\n    \"tools/coordinator/scoped_paid_windows_change_bindings_r12.py\",\n    \"tools/coordinator/scoped_publication_setup_read_r122.py\",\n    \"tools/coordinator/scoped_publication_parent_inputs_r122.py\",\n    \"tools/coordinator/scoped_ordinary_record_inputs_r122.py\",\n    \"tools/coordinator/performance_resource_scheduling_r122.py\",\n    \"tools/coordinator/stage_policy.py\",\n    \"tools/coordinator/scoped_native_execution.py\",\n    \"tools/coordinator/native_module_contract.py\",\n    \"tools/coordinator/native_task_evidence.py\",\n    \"tools/coordinator/native_grant_evidence.py\",\n    \"tools/coordinator/native_parent_catalog.py\",\n    \"tools/coordinator/native_publication_state.py\",\n    \"tools/coordinator/ordinary_module_evidence.py\",\n    \"tools/coordinator/native_subject_registry.py\",\n    \"tools/coordinator/build_scope_validation.py\"\n  ],\n  \"authorized_V4_changes\": {\n    \"build_resources.py\": \"11b5f7709b85b8b5d50c8fa4062b4c1b504495c75b2641244dade67c2bed5297\",\n    \"fresh_artifact.py\": \"4f0eae69925127eeee246210fc40c6eda9792504dd10cd493585e1dde5c4bc46\",\n    \"native_recovery_commands.py\": \"016991381573146e924e007476aa8603cab3bc3039248a914c74e5c46aa082a8\",\n    \"paid_batch_binding_r126.py\": \"8eb4f86aa40e3d735e87ecda63f9c2e3fb540039051dfd5a65d8d849a0bba511\"\n  }\n}\n")
OWNED_REFERENCE = json.loads(
    "{\r\n  \"schema\": \"OLD_VECTOR_REFERENCE_V1\",\r\n  \"source_sha256\": \"77a003bb50201e17e1f76c875ee24ec5c393a3e6c61b551b16b161a6bebe8ef1\",\r\n  \"profiles\": [\r\n    null,\r\n    \"OWNED_LEAN_HEADER_DATA_INPUTS_V1\",\r\n    \"OWNED_LEAN_METADATA_DATA_INPUTS_V1\",\r\n    \"OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1\",\r\n    \"OWNED_LEAN_BUILD_RECORD_INPUTS_V1\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V2\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V3\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V4\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V5\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V6\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V7\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V8\",\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V9\"\r\n  ],\r\n  \"vectors\": {\r\n    \"None/LEAN_FILE\": {\r\n      \"sha256\": \"94c85b07bdbb31d491a6781f5b5568d8342dcb195c250f9712011e95e12d075f\",\r\n      \"count\": 29\r\n    },\r\n    \"None/LAKE_MODULE\": {\r\n      \"sha256\": \"579343575ec4ef650515c3d94aeb80dbe5e8b4a30b3c55526586d784d0e353ef\",\r\n      \"count\": 32\r\n    },\r\n    \"OWNED_LEAN_HEADER_DATA_INPUTS_V1/LEAN_FILE\": {\r\n      \"sha256\": \"84bb6a14fff94aba2baf3183f0e536c896682e45606686fc8ec65ac0b6837fed\",\r\n      \"count\": 36\r\n    },\r\n    \"OWNED_LEAN_HEADER_DATA_INPUTS_V1/LAKE_MODULE\": {\r\n      \"sha256\": \"0f4e62a0f431c3b3ca9353ddc57da43d40b7162d01ff7cbf2abc4a97d88c3a78\",\r\n      \"count\": 39\r\n    },\r\n    \"OWNED_LEAN_METADATA_DATA_INPUTS_V1/LEAN_FILE\": {\r\n      \"sha256\": \"fdd9c762bf0d446a35b82674760ca9da90aac171d7ac101dd09bbf012508eff7\",\r\n      \"count\": 42\r\n    },\r\n    \"OWNED_LEAN_METADATA_DATA_INPUTS_V1/LAKE_MODULE\": {\r\n      \"sha256\": \"bca0492013e3b64b8e648b8de99a99886f8cb406b1883f76d0ba797e082a1c30\",\r\n      \"count\": 45\r\n    },\r\n    \"OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1/LEAN_FILE\": {\r\n      \"sha256\": \"060abecf06ae104691e696975d0700347c3d063fc07feba31900d64ea742e8c2\",\r\n      \"count\": 44\r\n    },\r\n    \"OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1/LAKE_MODULE\": {\r\n      \"sha256\": \"eaaeddf558bc65f384713a270037120dd2eecad7890c5c2411ce1ce51f8be88d\",\r\n      \"count\": 47\r\n    },\r\n    \"OWNED_LEAN_BUILD_RECORD_INPUTS_V1/LEAN_FILE\": {\r\n      \"sha256\": \"a11c6e8db60ee2e0b456fd73419f345b65abfb8f039dca19644c040e30d15cb5\",\r\n      \"count\": 46\r\n    },\r\n    \"OWNED_LEAN_BUILD_RECORD_INPUTS_V1/LAKE_MODULE\": {\r\n      \"sha256\": \"a321c5c4bd40d97446b918ab326499408c7c6630645bcd5d169009cf9dd24589\",\r\n      \"count\": 49\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V2/LEAN_FILE\": {\r\n      \"sha256\": \"a3ef7b6e1217f22a54b1f839e5e04a4b5fd6306e13c5a70c62864b33d07bc8f3\",\r\n      \"count\": 46\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V2/LAKE_MODULE\": {\r\n      \"sha256\": \"9a095ca0dfdcb0e5bf16fcb5bcbb6986991b8f76220fd325e607e487140761cb\",\r\n      \"count\": 49\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V3/LEAN_FILE\": {\r\n      \"sha256\": \"c9e36531f9437f25c9125cd7a0a46792259dbc71990ad7bfcf7f39bd2d9e62d2\",\r\n      \"count\": 47\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V3/LAKE_MODULE\": {\r\n      \"sha256\": \"e2ed038abc9133813142f2d8bc260da30f7dd44757d6d665322f4fc669821330\",\r\n      \"count\": 50\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V4/LEAN_FILE\": {\r\n      \"sha256\": \"7a53a0a39d46d01320d79d84d256e580ab80168060b5e7a3cd49873383e36bc5\",\r\n      \"count\": 50\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V4/LAKE_MODULE\": {\r\n      \"sha256\": \"24bf0f5b804f13d55ab93795095ab90ce86a364ddfe1a162ab76d84c3e702be7\",\r\n      \"count\": 53\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V5/LEAN_FILE\": {\r\n      \"sha256\": \"6b1874e68474ceb4f15220196378098a1ac929a76f17120f5d94c59b27a9e806\",\r\n      \"count\": 52\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V5/LAKE_MODULE\": {\r\n      \"sha256\": \"abdb69ed5d127f1b1bda2b1a70b01a93cc008e91f568b1640b052bc191b6a292\",\r\n      \"count\": 55\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V6/LEAN_FILE\": {\r\n      \"sha256\": \"28670e69e2a68fa4de5d9c2b5631c93dbf62d2c40019939b13986eb1e0a258ed\",\r\n      \"count\": 58\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V6/LAKE_MODULE\": {\r\n      \"sha256\": \"baffb3cb310505871a5ce0bc752fd2dddad18a1fdfc9dc232c19d096c1033654\",\r\n      \"count\": 61\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V7/LEAN_FILE\": {\r\n      \"sha256\": \"ca4adb795574787be21506fa9fb3971460581799a865f48d3cc84e645ec71cef\",\r\n      \"count\": 53\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V7/LAKE_MODULE\": {\r\n      \"sha256\": \"cbfef313c1191e4ed1c4b2b4160dcbc6a549a4cbad3fb7c630821d4881256a4f\",\r\n      \"count\": 56\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V8/LEAN_FILE\": {\r\n      \"sha256\": \"d83b7f7171f905ad1f67fd113ac05aff17afa96e745e4464192e372b0f0ea715\",\r\n      \"count\": 55\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V8/LAKE_MODULE\": {\r\n      \"sha256\": \"45a4f45d310b04025f4d208a83a20a4e698d2d6e9eff253be65e869ffd2617b6\",\r\n      \"count\": 58\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V9/LEAN_FILE\": {\r\n      \"sha256\": \"7c482b99fe5c4c6a9b65ba083c0feca15544c62ea820d21084373a49eced3056\",\r\n      \"count\": 61\r\n    },\r\n    \"OWNED_LEAN_PRODUCER_INPUTS_V9/LAKE_MODULE\": {\r\n      \"sha256\": \"a77b59c394dfd801e06f6b3fd845f34b50662a222ab0e15d313beb130ca86101\",\r\n      \"count\": 64\r\n    }\r\n  },\r\n  \"typed_v9\": {\r\n    \"LEAN_ARTIFACT_HEADER_TASK_INPUTS_V1\": {\r\n      \"sha256\": \"5abfe3fefcc1eba2ae143acbb2203997fa09b1d282d4e4e8f46c1612eb5d6b94\",\r\n      \"count\": 67\r\n    },\r\n    \"LEAN_BOUNDED_METADATA_TASK_INPUTS_V1\": {\r\n      \"sha256\": \"a9e0be7502f696c40a776060beea6d9ef8717832640d2b9bed1ae17216c64b45\",\r\n      \"count\": 72\r\n    },\r\n    \"LEAN_FIXED_NEGATIVE_TASK_INPUTS_V1\": {\r\n      \"sha256\": \"f482922682a32527b9359ac2818bc1df12ec91c14f40c05975e16777b33d86de\",\r\n      \"count\": 70\r\n    },\r\n    \"LEAN_ANCESTOR_DATA_TASK_INPUTS_V1\": {\r\n      \"sha256\": \"585381728151838c310922baec2740edd12794b6f00fc987a9617c90a7457426\",\r\n      \"count\": 72\r\n    },\r\n    \"LEAN_ANCESTOR_DATA_TASK_INPUTS_V2\": {\r\n      \"sha256\": \"db057836e6448bb276036e9e3d483ff1b670a48616e95a30edf175e8966904bd\",\r\n      \"count\": 73\r\n    }\r\n  }\r\n}\r\n")
FINGERPRINT = "tools/coordinator/build_fingerprint.py"
V9 = "OWNED_LEAN_PRODUCER_INPUTS_V9"
V10 = "OWNED_LEAN_PRODUCER_INPUTS_V10"


def vector_digest(value):
    return hashlib.sha256(json.dumps(
        value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def typed_bindings():
    fields = {
        data.HEADER_TASK_SCHEMA: data.HEADER_REFERENCE_FIELDS,
        data.METADATA_TASK_SCHEMA: data.METADATA_REFERENCE_FIELDS,
        data.NEGATIVE_TASK_SCHEMA: data.NEGATIVE_REFERENCE_FIELDS,
        data.ANCESTOR_TASK_SCHEMA: data.ANCESTOR_REFERENCE_FIELDS,
        data.ANCESTOR_ROOT_TASK_SCHEMA: data.ANCESTOR_ROOT_REFERENCE_FIELDS,
    }
    return [
        {"schema": schema, **{name: {"path": "work/session/vector/" + name + ".json",
         "bytes": 1, "sha256": "1" * 64} for name in names}}
        for schema, names in fields.items()
    ]


def references(paths):
    added = set(runtime.CURRENT_INPUTS) - set(runtime.V4_INPUTS)
    return [dict(path=p, bytes=1,
                 sha256=runtime.pin(Path(p).name) if p in added else "f" * 64) for p in paths]


def r126_inputs(generation):
    paths = runtime.current_inputs(
        (*legacy.R126_INPUTS, "synthetic-helper.py"), generation=generation)
    result = references(paths)
    pins = runtime.broker_modules(generation=generation)
    for item in result:
        name = Path(item["path"]).stem
        if item["path"] in legacy.R126_INPUTS:
            item["sha256"] = pins[name]
        elif item["path"] == "tools/coordinator/scoped_native_execution.py":
            item["sha256"] = runtime.pin("scoped_native_execution.py", generation=generation)
        elif generation == runtime.GENERATION and item["path"] in tuple(
                p for p in runtime.CURRENT_INPUTS if p not in runtime.V4_INPUTS):
            item["sha256"] = runtime.pin(Path(item["path"]).name)
    return result


class RuntimeCatalogueGenerationsTests(unittest.TestCase):
    def test_canonical_v3_pins_and_vectors_survive_current_catalogue_changes(self):
        self.assertEqual(REFERENCE["canonical_runtime_sha256"],
            "598aefc48579c9815e35bce2ebe0ead54dd4984a8a3447d08c4845574869a1ae")
        self.assertEqual(runtime.V2_PINS, REFERENCE["V2_PINS"])
        self.assertEqual(runtime.HISTORICAL_RECEIPT_PINS, REFERENCE["HISTORICAL_RECEIPT_PINS"])
        self.assertEqual(runtime.V3_PINS, REFERENCE["CURRENT_PINS"])
        self.assertIsNot(runtime.V3_PINS, runtime.CURRENT_PINS)
        self.assertEqual(runtime.V2_INPUTS, tuple(REFERENCE["V2_INPUTS"]))
        self.assertEqual(runtime.V3_INPUTS, tuple(REFERENCE["CURRENT_INPUTS"]))
        self.assertEqual(runtime.V4_INPUTS, (*runtime.V3_INPUTS, FINGERPRINT))
        added = ("native_artifact_map.py", "native_paid_map.py", "scoped_paid_l4_context.py",
                 "generation_recovery_policy.py")
        self.assertEqual(runtime.CURRENT_INPUTS,
                         (*runtime.V4_INPUTS, *("tools/coordinator/" + name for name in added)))
        self.assertEqual(tuple(runtime.CURRENT_PINS), (*runtime.V4_PINS, *added))
        expected_current = {**REFERENCE["CURRENT_PINS"], **REFERENCE["authorized_V4_changes"]}
        self.assertEqual(runtime.V4_PINS, expected_current)
        self.assertIsNot(runtime.V4_PINS, runtime.CURRENT_PINS)
        for name in ("paid_batch_binding_r126.py", "scoped_leaf_producer_r126.py",
                     "scoped_native_execution.py"):
            self.assertNotEqual(runtime.CURRENT_PINS[name], runtime.V4_PINS[name])
        self.assertEqual(runtime.V3_GENERATION, "SCOPED_NATIVE_RUNTIME_V3")
        self.assertEqual(runtime.V4_GENERATION, "SCOPED_NATIVE_RUNTIME_V4")
        self.assertEqual(runtime.GENERATION, "SCOPED_NATIVE_RUNTIME_V5")
        for generation, original in (
                (runtime.HISTORICAL_GENERATION, REFERENCE["V2_INPUTS"]),
                (runtime.V3_GENERATION, REFERENCE["CURRENT_INPUTS"]),
                (runtime.V4_GENERATION, (*REFERENCE["CURRENT_INPUTS"], FINGERPRINT))):
            self.assertEqual(
                runtime.current_inputs(("original-input", "helper"), generation=generation),
                ("original-input", *original, "helper"))
        with patch.dict(runtime.CURRENT_PINS,
                {name: "f" * 64 for name in REFERENCE["authorized_V4_changes"]}):
            for name, digest in REFERENCE["CURRENT_PINS"].items():
                self.assertEqual(runtime.pin(name, generation=runtime.V3_GENERATION), digest)
            for name, digest in REFERENCE["V2_PINS"].items():
                self.assertEqual(runtime.pin(name, generation=runtime.HISTORICAL_GENERATION), digest)
        with self.assertRaisesRegex(ValueError, "UNKNOWN_GENERATION"):
            runtime.pin("fresh_artifact.py", generation="SCOPED_NATIVE_RUNTIME_V6")

    def test_owned_v9_vectors_stay_exact_and_v10_binds_only_real_fingerprint_owner(self):
        cases = [
            ("LEAN_FILE", "FinitePGroups/Fixture.lean", None),
            ("LAKE_MODULE", "FinitePGroups.Fixture", None),
            *(("LEAN_FILE", "work/session/vector/bounded_inspector.lean", binding)
              for binding in typed_bindings()),
        ]
        for kind, target, binding in cases:
            with self.subTest(kind=kind, typed=binding and binding["schema"]):
                old = owned._owned_lean_inputs(
                    kind, target, header_data=binding, input_profile=V9)
                expected = (OWNED_REFERENCE["typed_v9"][binding["schema"]] if binding
                            else OWNED_REFERENCE["vectors"][V9 + "/" + kind])
                self.assertEqual(len(old), expected["count"])
                self.assertEqual(vector_digest(old), expected["sha256"])
                current = owned._owned_lean_inputs(
                    kind, target, header_data=binding, input_profile=V10)
                self.assertEqual(current, (*old[:-1], FINGERPRINT, old[-1]))
                self.assertNotIn(FINGERPRINT, old)
                self.assertEqual(current.count(FINGERPRINT), 1)
        # This selector describes authenticated legacy R126 suffixes; the owned
        # protocol above retains its independent exact ordered-vector validator.
        for generation in (runtime.HISTORICAL_GENERATION, runtime.V3_GENERATION, runtime.V4_GENERATION):
            values = runtime.current_inputs(("helper",), generation=generation)
            self.assertEqual(runtime.recorded_generation(references(values)), generation)
        previous = runtime.current_inputs(("helper",), generation=runtime.V4_GENERATION)
        added = tuple(p for p in runtime.CURRENT_INPUTS if p not in runtime.V4_INPUTS)
        self.assertEqual(runtime.current_inputs(("helper",)), (*previous[:-1], *added, previous[-1]))
        partial = next(path for path in runtime.V3_INPUTS if path not in runtime.V2_INPUTS)
        invalid = [
            [FINGERPRINT],
            [*runtime.V2_INPUTS, FINGERPRINT],
            [path for path in runtime.CURRENT_INPUTS if path != partial],
        ]
        for paths in invalid:
            with self.subTest(mixed=paths):
                with self.assertRaisesRegex(ValueError, "MIXED_GENERATION"):
                    runtime.recorded_generation(references(paths))
        self.assertIsNone(runtime.recorded_generation(references(["old-unversioned-helper"])))

    def test_actual_r126_history_reader_rejects_both_cross_version_pin_substitutions(self):
        for generation in (runtime.HISTORICAL_GENERATION, runtime.V3_GENERATION,
                           runtime.V4_GENERATION, runtime.GENERATION):
            values = r126_inputs(generation)
            preserved = json.dumps(values, sort_keys=True)
            self.assertEqual(runtime.recorded_generation(values), generation)
            self.assertEqual([r["path"] for r in legacy.recorded_r126_sources(values)],
                             list(legacy.R126_INPUTS))
            self.assertEqual(json.dumps(values, sort_keys=True), preserved)
        previous_paths = [r["path"] for r in r126_inputs(runtime.V4_GENERATION)]
        added = [p for p in runtime.CURRENT_INPUTS if p not in runtime.V4_INPUTS]
        self.assertEqual([r["path"] for r in r126_inputs(runtime.GENERATION)],
                         [*previous_paths[:-1], *added, previous_paths[-1]])
        old = r126_inputs(runtime.V3_GENERATION)
        current = r126_inputs(runtime.GENERATION)
        old_selected = legacy.recorded_r126_sources(old)
        current_selected = legacy.recorded_r126_sources(current)
        self.assertEqual([item["path"] for item in old_selected], list(legacy.R126_INPUTS))
        self.assertEqual([item["path"] for item in current_selected], list(legacy.R126_INPUTS))
        paid = "tools/coordinator/paid_batch_binding_r126.py"
        old_pin = REFERENCE["CURRENT_PINS"]["paid_batch_binding_r126.py"]
        new_pin = runtime.pin("paid_batch_binding_r126.py")
        self.assertNotEqual(old_pin, new_pin)
        for values, wrong in ((old, new_pin), (current, old_pin)):
            altered = [dict(item) for item in values]
            next(item for item in altered if item["path"] == paid)["sha256"] = wrong
            with self.subTest(generation=runtime.recorded_generation(values)):
                with self.assertRaisesRegex(ValueError, "BROKER_RECORDED_SOURCE_GENERATION"):
                    legacy.recorded_r126_sources(altered)
        # The actual old caller's default is a literal V3, independent of the
        # new current default; no implicit upgrade of recorded legacy vectors.
        default = legacy.recorded_current_inputs(
            "LEAN_FRESH_ARTIFACT", "FinitePGroups/FrontierR4/KernelProjectionRank.lean")
        self.assertNotIn(FINGERPRINT, default)
        self.assertEqual(runtime.recorded_generation(references(default)), runtime.V3_GENERATION)
        self.assertEqual(runtime.pin("fresh_artifact.py", generation=runtime.V3_GENERATION),
                         REFERENCE["CURRENT_PINS"]["fresh_artifact.py"])
        self.assertEqual(runtime.pin("fresh_artifact.py"),
                         REFERENCE["authorized_V4_changes"]["fresh_artifact.py"])


    def test_complete_tuple_refuses_mixed_unknown_and_malformed_records(self):
        old = r126_inputs(runtime.V4_GENERATION)
        current = r126_inputs(runtime.GENERATION)
        changed_names = ("paid_batch_binding_r126.py", "scoped_leaf_producer_r126.py",
                         "scoped_native_execution.py", "bounded_paid_input_batch_r126.py",
                         "science_native_grant_r131.py")
        for baseline, foreign in ((old, current), (current, old)):
            for name in changed_names:
                values = copy.deepcopy(baseline)
                wrong = next(ref for ref in foreign if ref["path"].endswith("/" + name))
                next(ref for ref in values if ref["path"] == wrong["path"]).update(wrong)
                with self.subTest(mixed=name):
                    with self.assertRaisesRegex(ValueError, "SOURCE_GENERATION"):
                        legacy.recorded_r126_sources(values)
        variants = []
        for edit in ("unknown", "missing", "duplicate", "order", "bytes", "extra"):
            values = copy.deepcopy(current)
            if edit == "unknown": values[0]["sha256"] = "0" * 64
            elif edit == "missing": del values[0]
            elif edit == "duplicate": values.insert(0, dict(values[0]))
            elif edit == "order": values[0], values[1] = values[1], values[0]
            elif edit == "bytes": values[0]["bytes"] = True
            else: values[0]["unapproved"] = True
            variants.append((edit, values))
        for edit, values in variants:
            with self.subTest(edit=edit):
                with self.assertRaises(ValueError):
                    runtime.recorded_generation(values)
                with self.assertRaises(ValueError):
                    legacy.recorded_r126_sources(values)
        owner_paths = tuple(p for p in runtime.CURRENT_INPUTS if p not in runtime.V4_INPUTS)
        self.assertEqual(len(owner_paths), 4)
        for path in owner_paths:
            for edit in ("missing", "duplicate", "unknown", "shape"):
                values = copy.deepcopy(current)
                ref = next(r for r in values if r["path"] == path)
                if edit == "missing": values.remove(ref)
                elif edit == "duplicate": values.append(dict(ref))
                elif edit == "unknown": ref["sha256"] = "0" * 64
                else: ref["bytes"] = True
                with self.subTest(owner=path, edit=edit), self.assertRaises(ValueError):
                    runtime.recorded_generation(values)
        mixed = copy.deepcopy(old) + [dict(r) for r in current if r["path"] in owner_paths]
        with self.assertRaises(ValueError):
            runtime.recorded_generation(mixed)
        for profile in (legacy._R126_MODULES, legacy._R126_ACTIVE_MODULES):
            pins = [profile["scoped_leaf_producer_r126"], profile["paid_batch_binding_r126"],
                    legacy.R126_PROVIDER_SHA, profile["science_native_grant_r131"]]
            refs = [dict(path=p, bytes=1, sha256=s) for p, s in zip(legacy.R126_INPUTS, pins)]
            self.assertEqual(legacy.recorded_r126_sources(refs), refs)


    def test_exact_current_reader_identity_and_separate_execution_state(self):
        import paid_batch_binding_r126 as binding
        import scoped_leaf_producer_r126 as producer
        import scoped_leaf_producer_r12 as r12
        import scoped_native_execution as execution
        import build_runner
        import native_artifact_map as maps
        import native_paid_map as paid
        import scoped_paid_l4_context as l4
        self.assertIs(build_runner._r126_broker_binding(), binding)
        for module in (binding, producer, execution, maps, paid, l4):
            path = Path(module.__file__).resolve()
            raw = path.read_bytes()
            runtime.require_current_reader(module, path, raw)
            with self.subTest(module=module.__name__, rejection="old-pin"):
                with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_SOURCE"):
                    runtime.require_reader_implementation(
                        module, path, raw, runtime.V4_PINS.get(path.name, "0" * 64))
            with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_SOURCE"):
                runtime.require_current_reader(module, path, raw + b"\n# changed bytes\n")
            with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_ORIGIN"):
                runtime.require_current_reader(module, path.parent / "foreign" / path.name, raw)
        raw = Path(execution.__file__).read_bytes()
        original_code = execution.r126_publish.__code__
        try:
            execution.r126_publish.__code__ = (lambda *args: None).__code__
            with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_"):
                producer._execution_owner()
        finally:
            execution.r126_publish.__code__ = original_code
        self.assertIs(execution.r126_publish.__code__, original_code)
        runtime.require_current_reader(execution, Path(execution.__file__), raw)
        self.assertIs(producer._paid_l4_context, execution._r126_paid_l4_context)
        self.assertIs(producer._paid_map_context, execution._r126_paid_map_context)
        self.assertIsNot(producer._paid_l4_context, r12._paid_l4_context)
        self.assertIsNot(producer._paid_map_context, r12._paid_map_context)
        import tempfile
        original_context = producer._paid_l4_context
        with tempfile.TemporaryDirectory(prefix="split-context-") as folder:
            try:
                producer._paid_l4_context = r12._paid_l4_context
                with self.assertRaisesRegex(ValueError, "EXECUTION_CONTEXT_SPLIT"):
                    with producer.paid_l4_scope(Path(folder), "SYNTHETIC-SPLIT", lambda: None):
                        self.fail("split ContextVar reached real paid scope")
            finally:
                producer._paid_l4_context = original_context
        self.assertIs(producer._paid_l4_context, original_context)
        kernel = producer._paid_batch_provider()
        self.assertIs(kernel, binding.base)
        for name in ("ACTIVE", "READER", "CLIENT", "SharedMaps", "process_created"):
            self.assertIs(getattr(kernel, name), getattr(binding, name))
        self.assertEqual(execution.admission.__defaults__, (r12.TARGET,))
        import ast
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                self.assertFalse(any(alias.name == "scoped_leaf_producer_r126" for alias in node.names))
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "scoped_leaf_producer_r126")

        from types import SimpleNamespace
        r12_kernel = r12._paid_batch_provider()
        self.assertIs(r12_kernel.CLIENT, maps.R12.client)
        self.assertIs(kernel.CLIENT, maps.R126.client)
        self.assertIs(r12._paid_l4_context, maps.R12.l4)
        self.assertIs(producer._paid_l4_context, maps.R126.l4)
        marker = {"synthetic": "channel-result"}
        for scope, entry in ((maps.R12, r12._current_map),
                             (maps.R126, execution.r126__current_map)):
            calls = []
            channel = SimpleNamespace(request=lambda *args: calls.append(args) or marker)
            token = scope.client.set(channel)
            try:
                result = entry(Path("synthetic-root"), "Example", {}, {}, Path("pinned"), phase="prepare")
                self.assertIs(result, marker)
                self.assertEqual(calls[0][0], "prepare")
                channel.request = lambda *args: None
                if scope is maps.R126:
                    with self.assertRaisesRegex(ValueError, "R126_COLD_SUBSTITUTION_REFUSED"):
                        entry(Path("synthetic-root"), "Example", {}, {}, Path("pinned"), phase="finish")
                channel.request = lambda *args: self.fail("lower map called an upper channel")
                before = scope.phase.get()
                with patch.object(maps, "_current_map_in_scope", return_value=marker):
                    self.assertIs(maps.current_map(scope, Path("synthetic-root"), "Example", {}, {},
                                                   Path("pinned"), phase="prepare"), marker)
                self.assertEqual(scope.phase.get(), before)
            finally:
                scope.client.reset(token)



if __name__ == "__main__":
    unittest.main()
