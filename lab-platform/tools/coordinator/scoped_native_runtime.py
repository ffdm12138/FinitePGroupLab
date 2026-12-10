"""Versioned scoped-native execution identities with immutable V2 history.

The catalogue identifies exact implementation bytes and exact ordered inputs.
It never executes a module or grants native, current-input or mathematical proof.
"""
from __future__ import annotations

import ast
import builtins
import contextlib
import hashlib
import re
from pathlib import Path
from types import CodeType, FunctionType


HISTORICAL_GENERATION = "SCOPED_NATIVE_RUNTIME_V2"
V3_GENERATION = "SCOPED_NATIVE_RUNTIME_V3"
V4_GENERATION = "SCOPED_NATIVE_RUNTIME_V4"
V5_GENERATION = "SCOPED_NATIVE_RUNTIME_V5"
GENERATION = "SCOPED_NATIVE_RUNTIME_V6"

V2_PINS = {'asset_math_io.py': 'b7063bcc89cf3d15434fc5dc3fbba8ca80893226ff8e7937311af64d4118cff6', 'bounded_paid_input_batch_r122.py': '3f819d4e2fbddecbeb7c8d3c0e45e5912ce47ad6f7af57c36541f2b6f2c2b6f6', 'bounded_paid_input_batch_r126.py': 'd6d361086dae66b69703ecdad6f715544da35fdc27d7b71868876191b140e5cf', 'build_resources.py': '0f7d3728f2e311706fd581f0181f30f870aa48266a5acd58411db152560ef3ab', 'fresh_artifact.py': '8fa65de64143710733e49fccf99b9dbf766db47a4dc6f007fae367202423b168', 'fresh_full_tree.py': 'e7f3987e1dd536030ca7112ccc1d7a2ecc8a409359b50689299a0be9a95d022f', 'frontier_authority.py': 'b5f70ae5eb83c82758d6776edc42246a2e9cce3390381348571ff2e8f0165abb', 'p02_four_parent_publication_r12121.py': '01c4b9de23c21c6619b0e461bdfb271c438fb748c6fd5456e8aef0122bca32c1', 'p02_four_parent_runner_r12121.py': '84e6bd5287e0422b12624899bf7649133920996092726c6221e9c8ef0e08087a', 'paid_batch_binding_r126.py': '536ae7f3889081dbca1f1ae871bdcf4507aee9ba4069ea630a67f2c78ec69045', 'performance_resource_scheduling_r122.py': '1fcb87135ae2a7b8f1480f4e8ccb083bc2cc102f8a03733ca3decc0e19d87411', 'science_native_grant_r131.py': '59d62e1ec9beaf1d146f5af02daf2a09cfe96d0e91eba84438118984cb400d8c', 'scoped_four_parent_r12.py': 'fe54415ea460feed6ca3a68d20a829d3f63a33306a2d47b457027ea5cf9d3b80', 'scoped_l4_cold_map_r123.py': '0d342a1a2f9522029d9d8ec5dfbb251f7b565fa34fb8e7fe069245a483853e64', 'scoped_l4_resource_owner_r126.py': '532e08b9bc6e43c6a30dcbaa7992155163c26d5e12ff3a90b92b744061721293', 'scoped_leaf_producer_r12.py': 'c9b9ea7652f245ffcb72aff15acd79e8932b4a2ee3386c1d0a6b1e0244887e35', 'scoped_leaf_producer_r126.py': '352217919a277acd4d79367b8f4f5e3420c4121a6432e0d62add7d665ebef751', 'scoped_ordinary_record_inputs_r122.py': '0a322e25b916f9f0161e8a17a28f0bf86005cce3b05ce85022506bae9760cd92', 'scoped_paid_windows_change_bindings_r12.py': 'c595bf8d2bea70258dfc1f46380d6bce1f59f53828fe01c17b0f3f7aa7bb8fba', 'scoped_parent_setup_r12.py': 'b5f50c1c0fd6c4e2c2c5a933d6e7edad0a73684a825f2974fa56c7c7c35bc03c', 'scoped_publication_parent_inputs_r122.py': '4e6c8ee040de343591e09670a110b72a05693fcef40f57dac64bb10a984eb303', 'scoped_publication_setup_read_r122.py': 'c673c42e3f21e592dcf3cca1545ef5eeaf8013bd95ae2eb9f350b709b3fb856a', 'stage_policy.py': 'd22fd42a6742aedf6fa35f03ad238ecdddd27cf52dc11fa508549aef6cc128d6', 'theorem_tree_leaf.py': 'e763dc4ff8c5ed3b38d0961b2b00bdd5e9eaba056484b44a5cad0a276fa661cb'}

HISTORICAL_RECEIPT_PINS = {'late_native_execution_r12.py': '20173baa1cf8f345373ab2e6259afd5b9f7b2e6b1b5c8a617e268cbaf70df81c', 'late_native_publication_r12.py': '2dd12735f44f52431a8484103c47fab2f46a70ce618e6ca5581c408a693afa28', 'failed_native_artifact_receipt_r12.py': '0021dbcb5b518e7a4b324acf2626e6ad14fd3bf72b987d80cb4d0c2b06163d20'}

# V3 is frozen from canonical catalogue SHA256 598aefc48579c9815e35bce2ebe0ead54dd4984a8a3447d08c4845574869a1ae.
V3_PINS = {'asset_math_io.py': '7ebe4b5f968791ae09580b81984f9eb7c9769263a94e212cfdf93352aff34604', 'bounded_paid_input_batch_r122.py': '3f819d4e2fbddecbeb7c8d3c0e45e5912ce47ad6f7af57c36541f2b6f2c2b6f6', 'bounded_paid_input_batch_r126.py': '4de7d99858d3e1383523533a7b9dbfeb747ee39ba3520f368a6852209de0c2c1', 'build_intent_policy.py': 'd44bcd07cc01447d871abf4eb13e0ecbff35a066ce7fde098bd2d518bc4930c7', 'build_resources.py': 'f06076d66b5ea62d74ffcca94033cb58b243b8f6ac84b76d81b38809a2fb12da', 'build_scope_validation.py': '66fa130682eac5a72840f9679fb8b138491659566431fa562152b97f0ec0886a', 'failed_native_artifact_receipt_r12.py': 'a27940c34f1008f4f96ed31f6e4e828e3f591140d25e6383e10032cde121560f', 'fresh_artifact.py': '711629749e3eb04fdef936fa2b685a23ae028380557d16a33e229bff8733cae6', 'fresh_full_tree.py': 'e7f3987e1dd536030ca7112ccc1d7a2ecc8a409359b50689299a0be9a95d022f', 'frontier_authority.py': 'b5f70ae5eb83c82758d6776edc42246a2e9cce3390381348571ff2e8f0165abb', 'late_native_execution_r12.py': '05bf4cefdcf2751e9f73b13fe211a078d26177372e623e4da83e17ac0d68a14e', 'late_native_publication_r12.py': '327329d6808fc61499a35bcc79ba601f62bb41150e1f61b057fe4859f0097982', 'native_grant_evidence.py': '057795f95e8a1753304fdf0bea345482cd9f049c58b63297dbfa7fd9b70ea874', 'native_module_contract.py': '82072cfbd6964a7f4ee129ce9b5ebcad6df8e0531c8fda199ab673910e166f56', 'native_parent_catalog.py': '02238fd249b757ebefc95c8be587e7055d2ce06bb5ea6bc3af8b02d6ff0a4766', 'native_publication_state.py': 'f1df315cc686caa7c4cddfa6d07339d1d049678d4ffe022c2e153e01c0872ab1', 'native_recovery_commands.py': '441877f3f2a43d0738a77ae1e2ea5e48cae6da5b527fa498f582ba9f2c949777', 'native_subject_registry.py': 'b6db260c687df687b01d037ba96abf553d4125468e30f09abc46262834deaeee', 'native_task_evidence.py': '5e7db08f9e1a8d05fe6096336c23e41449504ad523b80d46c091712b4d2fb1dd', 'ordinary_module_evidence.py': '51b7b6f852567f1dfcfdf6109815e379494f0a0e53f5e290ae44419e438ba137', 'p02_four_parent_publication_r12121.py': '4e3b232b7412d1da5c9d1228dbad32fe4c960328fe3cb9a45521398ef236288a', 'p02_four_parent_runner_r12121.py': '3fdc73766452fe99d86d42ff0c648ae7e550f82a708f5e1a0c7c32558389b899', 'paid_batch_binding_r126.py': '765f8607a93c8e0ead1e4c4edded6a99ffefb97b383ec7aa0b935b8f7e6b0e55', 'performance_resource_scheduling_r122.py': '1fcb87135ae2a7b8f1480f4e8ccb083bc2cc102f8a03733ca3decc0e19d87411', 'science_native_grant_r131.py': '59d62e1ec9beaf1d146f5af02daf2a09cfe96d0e91eba84438118984cb400d8c', 'science_native_registration_r131.py': 'a727c718524c44c33c4f1aaf467372a240ca6b5f8796aa64292d1c5f9eb3854a', 'science_ordinary_history_r131.py': 'ea0022bc692714979b41f39f17617f7f7a491c6910a02193ec73705714c94546', 'science_registration_inputs.py': '9181cb6ba9baed5ea25db010a1a449d21f508f255e5075cd1f31b832a5018cc7', 'scoped_four_parent_r12.py': 'fe54415ea460feed6ca3a68d20a829d3f63a33306a2d47b457027ea5cf9d3b80', 'scoped_l4_cold_map_r123.py': '0d342a1a2f9522029d9d8ec5dfbb251f7b565fa34fb8e7fe069245a483853e64', 'scoped_l4_resource_owner_r126.py': '532e08b9bc6e43c6a30dcbaa7992155163c26d5e12ff3a90b92b744061721293', 'scoped_leaf_producer_r12.py': '0c0f882d29843ebf167da8faf2b0f31acee1ea92989e257e7378b5828372dfc4', 'scoped_leaf_producer_r126.py': '737134e9da82e19c48c5c0898ee2e424f2f8215b2bdbe889f67cb795f5527657', 'scoped_native_execution.py': 'b40c33fe96cafa04185e197e6b78ebe6ac7ab74927af5fdc8e70cee2221fd392', 'scoped_ordinary_record_inputs_r122.py': '8b981326e1184557beb2df57461f8a7081f5412c817f4b5ecf1b1b617810f6f6', 'scoped_paid_windows_change_bindings_r12.py': 'd48f611132eb7958286fe8c987bebb0c95b02ac9ed67c05a7855b66da33a9a9c', 'scoped_parent_setup_r12.py': 'ca850a2442fdb779f6dba090773e7c72bb0696708c34e062ca546e30b6a15e83', 'scoped_publication_parent_inputs_r122.py': '7d5c71c077db983ba00c4e55098be2fd34e64bd7511fd5836587e1ef9061a841', 'scoped_publication_setup_read_r122.py': '080d9b16dff0fa87e73a03155a10ec9d8ebc6080f1a4715af5f1447cb663aee2', 'stage_policy.py': 'eed537e7843d05d284ac7f28f23e4dacb835dea44789cbf3adfeab13638697de', 'task_admission_identity.py': '0a2933c68f8f906aa4f1e2b43e4ad22a61ea81acf2c074fa26944a22f13ad875', 'theorem_tree_leaf.py': 'e763dc4ff8c5ed3b38d0961b2b00bdd5e9eaba056484b44a5cad0a276fa661cb'}

V4_PINS = {'asset_math_io.py': '7ebe4b5f968791ae09580b81984f9eb7c9769263a94e212cfdf93352aff34604', 'bounded_paid_input_batch_r122.py': '3f819d4e2fbddecbeb7c8d3c0e45e5912ce47ad6f7af57c36541f2b6f2c2b6f6', 'bounded_paid_input_batch_r126.py': '4de7d99858d3e1383523533a7b9dbfeb747ee39ba3520f368a6852209de0c2c1', 'build_intent_policy.py': 'd44bcd07cc01447d871abf4eb13e0ecbff35a066ce7fde098bd2d518bc4930c7', 'build_resources.py': '11b5f7709b85b8b5d50c8fa4062b4c1b504495c75b2641244dade67c2bed5297', 'build_scope_validation.py': '66fa130682eac5a72840f9679fb8b138491659566431fa562152b97f0ec0886a', 'failed_native_artifact_receipt_r12.py': 'a27940c34f1008f4f96ed31f6e4e828e3f591140d25e6383e10032cde121560f', 'fresh_artifact.py': '4f0eae69925127eeee246210fc40c6eda9792504dd10cd493585e1dde5c4bc46', 'fresh_full_tree.py': 'e7f3987e1dd536030ca7112ccc1d7a2ecc8a409359b50689299a0be9a95d022f', 'frontier_authority.py': 'b5f70ae5eb83c82758d6776edc42246a2e9cce3390381348571ff2e8f0165abb', 'late_native_execution_r12.py': '05bf4cefdcf2751e9f73b13fe211a078d26177372e623e4da83e17ac0d68a14e', 'late_native_publication_r12.py': '327329d6808fc61499a35bcc79ba601f62bb41150e1f61b057fe4859f0097982', 'native_grant_evidence.py': '057795f95e8a1753304fdf0bea345482cd9f049c58b63297dbfa7fd9b70ea874', 'native_module_contract.py': '82072cfbd6964a7f4ee129ce9b5ebcad6df8e0531c8fda199ab673910e166f56', 'native_parent_catalog.py': '02238fd249b757ebefc95c8be587e7055d2ce06bb5ea6bc3af8b02d6ff0a4766', 'native_publication_state.py': 'f1df315cc686caa7c4cddfa6d07339d1d049678d4ffe022c2e153e01c0872ab1', 'native_recovery_commands.py': '016991381573146e924e007476aa8603cab3bc3039248a914c74e5c46aa082a8', 'native_subject_registry.py': 'b6db260c687df687b01d037ba96abf553d4125468e30f09abc46262834deaeee', 'native_task_evidence.py': '5e7db08f9e1a8d05fe6096336c23e41449504ad523b80d46c091712b4d2fb1dd', 'ordinary_module_evidence.py': '51b7b6f852567f1dfcfdf6109815e379494f0a0e53f5e290ae44419e438ba137', 'p02_four_parent_publication_r12121.py': '4e3b232b7412d1da5c9d1228dbad32fe4c960328fe3cb9a45521398ef236288a', 'p02_four_parent_runner_r12121.py': '3fdc73766452fe99d86d42ff0c648ae7e550f82a708f5e1a0c7c32558389b899', 'paid_batch_binding_r126.py': '8eb4f86aa40e3d735e87ecda63f9c2e3fb540039051dfd5a65d8d849a0bba511', 'performance_resource_scheduling_r122.py': '1fcb87135ae2a7b8f1480f4e8ccb083bc2cc102f8a03733ca3decc0e19d87411', 'science_native_grant_r131.py': '59d62e1ec9beaf1d146f5af02daf2a09cfe96d0e91eba84438118984cb400d8c', 'science_native_registration_r131.py': 'a727c718524c44c33c4f1aaf467372a240ca6b5f8796aa64292d1c5f9eb3854a', 'science_ordinary_history_r131.py': 'ea0022bc692714979b41f39f17617f7f7a491c6910a02193ec73705714c94546', 'science_registration_inputs.py': '9181cb6ba9baed5ea25db010a1a449d21f508f255e5075cd1f31b832a5018cc7', 'scoped_four_parent_r12.py': 'fe54415ea460feed6ca3a68d20a829d3f63a33306a2d47b457027ea5cf9d3b80', 'scoped_l4_cold_map_r123.py': '0d342a1a2f9522029d9d8ec5dfbb251f7b565fa34fb8e7fe069245a483853e64', 'scoped_l4_resource_owner_r126.py': '532e08b9bc6e43c6a30dcbaa7992155163c26d5e12ff3a90b92b744061721293', 'scoped_leaf_producer_r12.py': '0c0f882d29843ebf167da8faf2b0f31acee1ea92989e257e7378b5828372dfc4', 'scoped_leaf_producer_r126.py': '737134e9da82e19c48c5c0898ee2e424f2f8215b2bdbe889f67cb795f5527657', 'scoped_native_execution.py': 'b40c33fe96cafa04185e197e6b78ebe6ac7ab74927af5fdc8e70cee2221fd392', 'scoped_ordinary_record_inputs_r122.py': '8b981326e1184557beb2df57461f8a7081f5412c817f4b5ecf1b1b617810f6f6', 'scoped_paid_windows_change_bindings_r12.py': 'd48f611132eb7958286fe8c987bebb0c95b02ac9ed67c05a7855b66da33a9a9c', 'scoped_parent_setup_r12.py': 'ca850a2442fdb779f6dba090773e7c72bb0696708c34e062ca546e30b6a15e83', 'scoped_publication_parent_inputs_r122.py': '7d5c71c077db983ba00c4e55098be2fd34e64bd7511fd5836587e1ef9061a841', 'scoped_publication_setup_read_r122.py': '080d9b16dff0fa87e73a03155a10ec9d8ebc6080f1a4715af5f1447cb663aee2', 'stage_policy.py': 'eed537e7843d05d284ac7f28f23e4dacb835dea44789cbf3adfeab13638697de', 'task_admission_identity.py': '0a2933c68f8f906aa4f1e2b43e4ad22a61ea81acf2c074fa26944a22f13ad875', 'theorem_tree_leaf.py': 'e763dc4ff8c5ed3b38d0961b2b00bdd5e9eaba056484b44a5cad0a276fa661cb'}
V5_PINS = {'asset_math_io.py': 'c820a80d7bc599f698db8a4af7979d4d9d56a54455994b5550731bb7fc2a0a80', 'bounded_paid_input_batch_r122.py': 'b6ce57705f1becb729926afc7767b66704682912f09c047c9a51cab7ba033946', 'bounded_paid_input_batch_r126.py': '7d481ed2b908312d5034fc7f443f2b5060c74594113f3f6f17ab83f1e409d050', 'build_intent_policy.py': 'd44bcd07cc01447d871abf4eb13e0ecbff35a066ce7fde098bd2d518bc4930c7', 'build_resources.py': 'e3d4e027450ef1fdea0605457ef6925219a3e80801190f9f4701a7fb975d8e7a', 'build_scope_validation.py': 'd52d6983d99f62df05864fb47d18b6b8945a4a0f39e81d86a954cd3c4f15e5fe', 'failed_native_artifact_receipt_r12.py': '75b3911c9b34be7c480ec17532cb6d9402f73b915225479ee1318e20ea56cc15', 'fresh_artifact.py': '4f0eae69925127eeee246210fc40c6eda9792504dd10cd493585e1dde5c4bc46', 'fresh_full_tree.py': 'e65107de5f89b252c715e18b15fe8e48beac04f7cb201de22a1483be0aa96b61', 'frontier_authority.py': 'b5f70ae5eb83c82758d6776edc42246a2e9cce3390381348571ff2e8f0165abb', 'late_native_execution_r12.py': '05bf4cefdcf2751e9f73b13fe211a078d26177372e623e4da83e17ac0d68a14e', 'late_native_publication_r12.py': '5e6228422b61f96d2eed76a7387351bcd87d46f0d6cc90989d26ab922adbd023', 'native_grant_evidence.py': 'e37f16522ea5ddaf75a2436f12cba1ffb808ef4c92206436975fdaadbf6f9150', 'native_module_contract.py': '82072cfbd6964a7f4ee129ce9b5ebcad6df8e0531c8fda199ab673910e166f56', 'native_parent_catalog.py': 'f5eb6e6b23caf9ce189564a42d5afa4dde3dff56ba625de795571bf691935fa3', 'native_publication_state.py': '34e1434855f4fb54765becf1ad12823de5051d02a2b27d4cad52b55fbd58485e', 'native_recovery_commands.py': '016991381573146e924e007476aa8603cab3bc3039248a914c74e5c46aa082a8', 'native_subject_registry.py': 'b6db260c687df687b01d037ba96abf553d4125468e30f09abc46262834deaeee', 'native_task_evidence.py': '72989607ac3a70d6ccd801f496b22452b35268ba2188829824e2b029bce75472', 'ordinary_module_evidence.py': '0a8977da7d25fc7cb0e86c49f7fd1329bba3d473db56aa8f3c7a1fb0c6cadcec', 'p02_four_parent_publication_r12121.py': '4e3b232b7412d1da5c9d1228dbad32fe4c960328fe3cb9a45521398ef236288a', 'p02_four_parent_runner_r12121.py': '76606267aa79fe86b34563f4a0af92a045c2702594821c421dcee5504dc2222d', 'paid_batch_binding_r126.py': '1ca92ef4c2b3a6a0be12973fcbb9bf76989a686faac6dfc55f42b100b68d7aaf', 'performance_resource_scheduling_r122.py': '1fcb87135ae2a7b8f1480f4e8ccb083bc2cc102f8a03733ca3decc0e19d87411', 'science_native_grant_r131.py': 'ed88772620ca44551b8418585d0922c976b1a63c32241e4aac13cd6a28f1b7c5', 'science_native_registration_r131.py': 'a727c718524c44c33c4f1aaf467372a240ca6b5f8796aa64292d1c5f9eb3854a', 'science_ordinary_history_r131.py': 'ea0022bc692714979b41f39f17617f7f7a491c6910a02193ec73705714c94546', 'science_registration_inputs.py': '9181cb6ba9baed5ea25db010a1a449d21f508f255e5075cd1f31b832a5018cc7', 'scoped_four_parent_r12.py': 'd640972f8b90ca99165ad2d5c66ca1dc39ba81fa34f2a6d1441fd6166384acca', 'scoped_l4_cold_map_r123.py': '6802fed10450c25f532ee7e189ebb80ba23d40802421525b7f8db88681414d19', 'scoped_l4_resource_owner_r126.py': 'feda2c33b17821dc2e565a933a4760b92b2f0c851c132b12fe27b643a89546c9', 'scoped_leaf_producer_r12.py': 'eeac43ebc2a6aca80b8d309d822aad65f731cf5892af709e833da451bc874f0a', 'scoped_leaf_producer_r126.py': 'd5272266b3b5a3fe46617b49e2b50e3becc5de46d2931fe0c1e893b4bcd36b66', 'scoped_native_execution.py': '7e4e8f60569749e8d1a08a5649d83c4bd3d808c34c1326b5408bc2e1a1eda79e', 'scoped_ordinary_record_inputs_r122.py': '8b981326e1184557beb2df57461f8a7081f5412c817f4b5ecf1b1b617810f6f6', 'scoped_paid_windows_change_bindings_r12.py': 'c5a00c5239d782974b3556a197b43e54ae5d10b14a8bcd998ef2e0a6e85f4e5c', 'scoped_parent_setup_r12.py': 'dfe5be8a1bcfcd8b340350a637733f5f87bd67651b963bfd53bf07c1b43b7e69', 'scoped_publication_parent_inputs_r122.py': '7d5c71c077db983ba00c4e55098be2fd34e64bd7511fd5836587e1ef9061a841', 'scoped_publication_setup_read_r122.py': '080d9b16dff0fa87e73a03155a10ec9d8ebc6080f1a4715af5f1447cb663aee2', 'stage_policy.py': '9a83d92eb4078eb73e472e9c0158066622f1c6f2ca6e26162d6de28f2bef34ca', 'task_admission_identity.py': '0a2933c68f8f906aa4f1e2b43e4ad22a61ea81acf2c074fa26944a22f13ad875', 'theorem_tree_leaf.py': 'e763dc4ff8c5ed3b38d0961b2b00bdd5e9eaba056484b44a5cad0a276fa661cb', 'native_artifact_map.py': 'f9cf8b23cc66d9c0021852e1b1824cb97f3733000c6780e7b2d187b237f834dd', 'native_paid_map.py': '45999ae55ae4f117f741026d5b26304f81e33101e4e1e38a1d7bc7cf61decc0a', 'scoped_paid_l4_context.py': '92fcafe8d5cb4031178bc7640caf92fd34b9df3ab6497470e0fec071c2fa6f3b', 'generation_recovery_policy.py': '8435679d89bc29915ff9a6ffbbf3ade940bb50472d09b6f8f6971b314b4e42d1'}

# V6 qualifies the exact committed 421143f / 98eea69 reader bytes.
# Historical V5 pins above remain a distinct, immutable catalogue.
CURRENT_PINS = {
    'historical_registration_archive_r131.py': 'e7ba9539c011c19f3cce48ffd2907284ee295cd9858d4fc15f22a8071605010d',
    'historical_owned_module_origin_r131.py': '67ab415a00cb3f8f78094b64908549342e85294dcfcb6b75f1efcc05252b902f',
    'asset_math_io.py': 'c820a80d7bc599f698db8a4af7979d4d9d56a54455994b5550731bb7fc2a0a80',
    'bounded_paid_input_batch_r122.py': 'b6ce57705f1becb729926afc7767b66704682912f09c047c9a51cab7ba033946',
    'bounded_paid_input_batch_r126.py': '7d481ed2b908312d5034fc7f443f2b5060c74594113f3f6f17ab83f1e409d050',
    'build_intent_policy.py': 'e7df1ee8988c1cca40dd03a620dbb507223420dda21fb234181eee6d1594f636',
    'build_resources.py': 'e3d4e027450ef1fdea0605457ef6925219a3e80801190f9f4701a7fb975d8e7a',
    'build_scope_validation.py': '859b0e86d94032a46384719e7fe9deb9f4c23065919c528bc2d7e5a2ef587b97',
    'failed_native_artifact_receipt_r12.py': 'a59e669e615da37b3afab4a7c4bd9f774a825e33fadb3e970b5dd698cd00e995',
    'fresh_artifact.py': '2592a7c82dc76adf2f6fa5331ed7c88d04b40668033deb8bc65f824301371eac',
    'fresh_full_tree.py': 'e65107de5f89b252c715e18b15fe8e48beac04f7cb201de22a1483be0aa96b61',
    'frontier_authority.py': '369ecd57d4f2ffd4b1e3264ce4289149b2e9b587555888d9ad84ef550145f35f',
    'late_native_execution_r12.py': 'f74c631ccde21415f0abe6dae955d70d8d8d01b54fd085daeff2362d4aee5272',
    'late_native_publication_r12.py': '5e6228422b61f96d2eed76a7387351bcd87d46f0d6cc90989d26ab922adbd023',
    'native_grant_evidence.py': '1c87a7bc43fe36d6a8ec433dfd9452fb48651d532532b72b1eb32d15a24cb96b',
    'native_module_contract.py': 'de6d4fd6fbb0581cc88cdfc49d3daddb6103e2b383de1c6bd4a01901da5c4139',
    'native_parent_catalog.py': 'f5eb6e6b23caf9ce189564a42d5afa4dde3dff56ba625de795571bf691935fa3',
    'native_publication_state.py': '34e1434855f4fb54765becf1ad12823de5051d02a2b27d4cad52b55fbd58485e',
    'native_recovery_commands.py': '016991381573146e924e007476aa8603cab3bc3039248a914c74e5c46aa082a8',
    'native_subject_registry.py': '405e3154253bbb28aefaef8243eb845219c177cfe336f5268637c390d7aacc35',
    'native_task_evidence.py': 'c52cb5a7f2d6ca3e1200ba925cbfef952fd247ae8d620df096c6fa2c008d3873',
    'ordinary_module_evidence.py': 'bd301d3c8c064611bc4985a147d226953468e423f79193c986e39ccca562b062',
    'p02_four_parent_publication_r12121.py': '6a632fb4bf8716571ba6a25482e1f694999c2a6dbf19e90dd0296feacfef9945',
    'p02_four_parent_runner_r12121.py': '76606267aa79fe86b34563f4a0af92a045c2702594821c421dcee5504dc2222d',
    'paid_batch_binding_r126.py': '1ca92ef4c2b3a6a0be12973fcbb9bf76989a686faac6dfc55f42b100b68d7aaf',
    'performance_resource_scheduling_r122.py': '20f221c65e605b70fb45e846c2e3dd602eb02abb001c40bc58cf2cde12d19464',
    'science_native_grant_r131.py': 'ed88772620ca44551b8418585d0922c976b1a63c32241e4aac13cd6a28f1b7c5',
    'science_native_registration_r131.py': 'a727c718524c44c33c4f1aaf467372a240ca6b5f8796aa64292d1c5f9eb3854a',
    'science_ordinary_history_r131.py': 'ea0022bc692714979b41f39f17617f7f7a491c6910a02193ec73705714c94546',
    'science_registration_inputs.py': '9181cb6ba9baed5ea25db010a1a449d21f508f255e5075cd1f31b832a5018cc7',
    'scoped_four_parent_r12.py': 'd640972f8b90ca99165ad2d5c66ca1dc39ba81fa34f2a6d1441fd6166384acca',
    'scoped_l4_cold_map_r123.py': '6802fed10450c25f532ee7e189ebb80ba23d40802421525b7f8db88681414d19',
    'scoped_l4_resource_owner_r126.py': 'feda2c33b17821dc2e565a933a4760b92b2f0c851c132b12fe27b643a89546c9',
    'scoped_leaf_producer_r12.py': 'd23349b9819f8c1469644a811d08258cf1d88c54ff7fa6a1aad713984b072a9f',
    'scoped_leaf_producer_r126.py': 'd5272266b3b5a3fe46617b49e2b50e3becc5de46d2931fe0c1e893b4bcd36b66',
    'scoped_native_execution.py': '7e4e8f60569749e8d1a08a5649d83c4bd3d808c34c1326b5408bc2e1a1eda79e',
    'scoped_ordinary_record_inputs_r122.py': '8b981326e1184557beb2df57461f8a7081f5412c817f4b5ecf1b1b617810f6f6',
    'scoped_paid_windows_change_bindings_r12.py': '87d9e0a912e842e4febec16ff52590224751a149384750b1258492eeb4185902',
    'scoped_parent_setup_r12.py': 'dfe5be8a1bcfcd8b340350a637733f5f87bd67651b963bfd53bf07c1b43b7e69',
    'scoped_publication_parent_inputs_r122.py': '7d5c71c077db983ba00c4e55098be2fd34e64bd7511fd5836587e1ef9061a841',
    'scoped_publication_setup_read_r122.py': '080d9b16dff0fa87e73a03155a10ec9d8ebc6080f1a4715af5f1447cb663aee2',
    'stage_policy.py': '9162aa705d02f75ff4c5988d426b75ff4959e1631628c01afa32ed9010fa0c0c',
    'task_admission_identity.py': '0a2933c68f8f906aa4f1e2b43e4ad22a61ea81acf2c074fa26944a22f13ad875',
    'theorem_tree_leaf.py': 'cc9e119016dc5c088ceee37554eb08a076d785d4fdffa7903fc7d8ddc318a76e',
    'native_artifact_map.py': '5a15ad9c3f6e9895b236db31b3c764a01335f314f8cf0e9f858ed9767c5fd427',
    'native_paid_map.py': 'be21240824f64b8be726dfc388277f5ece4eda5c68971e475c8d70848fe8b304',
    'scoped_paid_l4_context.py': 'ed115dd478d910b8ea3dded5c55c8b357b5e9cc8535439c837eabf4e10cff14e',
    'generation_recovery_policy.py': '57cef4269cec4ae4a347f25f0b18bb08b78bef3b7d39ce84d600da97ec02548c',
}

GROUPS = {'L4_CORE': ('scoped_leaf_producer_r12.py', 'bounded_paid_input_batch_r122.py', 'scoped_paid_windows_change_bindings_r12.py'), 'L4_OWNER': ('scoped_leaf_producer_r12.py', 'bounded_paid_input_batch_r122.py', 'scoped_paid_windows_change_bindings_r12.py', 'scoped_l4_cold_map_r123.py'), 'R126': ('bounded_paid_input_batch_r126.py', 'science_native_grant_r131.py', 'paid_batch_binding_r126.py', 'scoped_leaf_producer_r126.py'), 'PAID_MAP': ('native_artifact_map.py', 'native_paid_map.py', 'scoped_paid_l4_context.py')}

V2_INPUTS = ('tools/coordinator/scoped_native_runtime.py', 'tools/coordinator/direct_native_evidence.py', 'tools/coordinator/build_evidence_io.py', 'tools/coordinator/build_intent_policy.py', 'tools/coordinator/build_records.py', 'tools/coordinator/owned_native_records.py', 'tools/coordinator/legacy_native_protocol.py', 'tools/coordinator/legacy_native_evidence.py', 'tools/coordinator/bounded_paid_input_batch_r122.py', 'tools/coordinator/scoped_paid_windows_change_bindings_r12.py', 'tools/coordinator/scoped_publication_setup_read_r122.py', 'tools/coordinator/scoped_publication_parent_inputs_r122.py', 'tools/coordinator/scoped_ordinary_record_inputs_r122.py', 'tools/coordinator/performance_resource_scheduling_r122.py', 'tools/coordinator/stage_policy.py')

V3_INPUTS = ('tools/coordinator/scoped_native_runtime.py', 'tools/coordinator/direct_native_evidence.py', 'tools/coordinator/build_evidence_io.py', 'tools/coordinator/build_intent_policy.py', 'tools/coordinator/build_records.py', 'tools/coordinator/owned_native_records.py', 'tools/coordinator/legacy_native_protocol.py', 'tools/coordinator/legacy_native_evidence.py', 'tools/coordinator/bounded_paid_input_batch_r122.py', 'tools/coordinator/scoped_paid_windows_change_bindings_r12.py', 'tools/coordinator/scoped_publication_setup_read_r122.py', 'tools/coordinator/scoped_publication_parent_inputs_r122.py', 'tools/coordinator/scoped_ordinary_record_inputs_r122.py', 'tools/coordinator/performance_resource_scheduling_r122.py', 'tools/coordinator/stage_policy.py', 'tools/coordinator/scoped_native_execution.py', 'tools/coordinator/native_module_contract.py', 'tools/coordinator/native_task_evidence.py', 'tools/coordinator/native_grant_evidence.py', 'tools/coordinator/native_parent_catalog.py', 'tools/coordinator/native_publication_state.py', 'tools/coordinator/ordinary_module_evidence.py', 'tools/coordinator/native_subject_registry.py', 'tools/coordinator/build_scope_validation.py')

V4_INPUTS = V3_INPUTS + ("tools/coordinator/build_fingerprint.py",)
V5_INPUTS = V4_INPUTS + ('tools/coordinator/native_artifact_map.py', 'tools/coordinator/native_paid_map.py', 'tools/coordinator/scoped_paid_l4_context.py', 'tools/coordinator/generation_recovery_policy.py')
CURRENT_INPUTS = V5_INPUTS


def pin(name, *, generation=GENERATION):
    key = name if name.endswith(".py") else name + ".py"
    if generation == HISTORICAL_GENERATION:
        return V2_PINS[key]
    if generation == V3_GENERATION:
        return V3_PINS[key]
    if generation == V4_GENERATION:
        return V4_PINS[key]
    if generation == V5_GENERATION:
        return V5_PINS[key]
    if generation != GENERATION:
        raise ValueError("SCOPED_NATIVE_RUNTIME:UNKNOWN_GENERATION")
    return CURRENT_PINS[key]


def group(name, *, generation=GENERATION):
    return {filename: pin(filename, generation=generation) for filename in GROUPS[name]}


def broker_modules(*, generation=GENERATION):
    return {filename[:-3]: digest for filename, digest in group("R126", generation=generation).items()}


def current_inputs(recorded, *, generation=GENERATION):
    """Append the selected actual direct dependencies, keeping helper last."""
    if type(recorded) is not tuple or not recorded:
        raise ValueError("SCOPED_NATIVE_RUNTIME:RECORDED_VECTOR_REQUIRED")
    if generation == HISTORICAL_GENERATION:
        extra = V2_INPUTS
    elif generation == V3_GENERATION:
        extra = V3_INPUTS
    elif generation == V4_GENERATION:
        extra = V4_INPUTS
    elif generation == V5_GENERATION:
        extra = V5_INPUTS
    elif generation == GENERATION:
        extra = CURRENT_INPUTS
    else:
        raise ValueError("SCOPED_NATIVE_RUNTIME:UNKNOWN_GENERATION")
    added = tuple(path for path in extra if path not in recorded)
    return (*recorded[:-1], *added, recorded[-1])


def recorded_generation(inputs):
    """Select one complete distinguishing suffix of authenticated legacy inputs.

    The original reader still checks the whole ordered vector, reference shapes,
    subject digest and original evidence joins. Owned V9/V10 have their own
    exact vector validator; this selector grants no standalone authority.
    V5 and V6 use distinct exact map/lifetime and recovery-control source tuples.
    Their complete owner tuple and, when present, complete broker/execution tuple
    distinguish them from immutable V4. No mixed or intermediate tuple is accepted.
    """
    paths = [ref.get("path") for ref in inputs if type(ref) is dict]
    v4_only = tuple(path for path in V4_INPUTS if path not in V3_INPUTS)
    v4_present = tuple(path for path in v4_only if path in paths)
    maps_current = _current_owner_generation(inputs)
    if V3_INPUTS[0] not in paths:
        if v4_present or maps_current:
            raise ValueError("SCOPED_NATIVE_RUNTIME:MIXED_GENERATION")
        return None
    v3_only = tuple(path for path in V3_INPUTS if path not in V2_INPUTS)
    v3_present = tuple(path for path in v3_only if path in paths)
    if v3_present and v3_present != v3_only:
        raise ValueError("SCOPED_NATIVE_RUNTIME:MIXED_GENERATION")
    if v4_present:
        if v4_present != v4_only or v3_present != v3_only:
            raise ValueError("SCOPED_NATIVE_RUNTIME:MIXED_GENERATION")
        return _r126_generation(inputs)
    if maps_current:
        raise ValueError("SCOPED_NATIVE_RUNTIME:MIXED_GENERATION")
    return V3_GENERATION if v3_present else HISTORICAL_GENERATION


def _current_owner_generation(inputs):
    """Recognize a complete V5 or V6 owner tuple without granting evidence authority."""
    paths = tuple(path for path in V5_INPUTS if path not in V4_INPUTS)
    refs = [ref for ref in inputs if type(ref) is dict and ref.get("path") in paths]
    if not refs:
        return None
    if (len(refs) != len(paths) or tuple(ref["path"] for ref in refs) != paths
            or any(set(ref) != {"path", "bytes", "sha256"}
                   or type(ref["bytes"]) is not int or ref["bytes"] <= 0
                   or type(ref["sha256"]) is not str for ref in refs)):
        raise ValueError("SCOPED_NATIVE_RUNTIME:INVALID_CURRENT_MAP_SOURCE_REFS")
    for generation in (V5_GENERATION, GENERATION):
        if all(ref["sha256"] == pin(Path(ref["path"]).name, generation=generation)
               for ref in refs):
            return generation
    raise ValueError("SCOPED_NATIVE_RUNTIME:INVALID_CURRENT_MAP_SOURCE_REFS")


def _current_owner_sources(inputs):
    """Compatibility predicate; generation selection uses the exact owner tuple."""
    return _current_owner_generation(inputs) is not None


def _r126_generation(inputs):
    """Select an approved complete R126 tuple inside the unchanged V4 vector."""
    paths = (
        "tools/coordinator/scoped_leaf_producer_r126.py",
        "tools/coordinator/paid_batch_binding_r126.py",
        "tools/coordinator/bounded_paid_input_batch_r126.py",
        "tools/coordinator/science_native_grant_r131.py",
    )
    refs = [ref for ref in inputs
            if type(ref) is dict and ref.get("path") in paths]
    owner_generation = _current_owner_generation(inputs)
    if not refs:
        return owner_generation or V4_GENERATION
    if (len(refs) != len(paths)
            or tuple(ref["path"] for ref in refs) != paths
            or any(set(ref) != {"path", "bytes", "sha256"}
                   or type(ref["bytes"]) is not int or ref["bytes"] < 0
                   or type(ref["sha256"]) is not str
                   or re.fullmatch("[0-9a-f]{64}", ref["sha256"]) is None
                   for ref in refs)):
        raise ValueError("SCOPED_NATIVE_RUNTIME:INVALID_R126_SOURCE_REFS")
    execution = [ref for ref in inputs if type(ref) is dict
                 and ref.get("path") == "tools/coordinator/scoped_native_execution.py"]
    if (len(execution) != 1 or set(execution[0]) != {"path", "bytes", "sha256"}
            or type(execution[0]["bytes"]) is not int or execution[0]["bytes"] < 0
            or type(execution[0]["sha256"]) is not str
            or re.fullmatch("[0-9a-f]{64}", execution[0]["sha256"]) is None):
        raise ValueError("SCOPED_NATIVE_RUNTIME:INVALID_R126_EXECUTION_REF")
    actual = {Path(ref["path"]).name: ref["sha256"] for ref in refs}
    matched = False
    for generation in (V4_GENERATION, V5_GENERATION, GENERATION):
        if (actual == group("R126", generation=generation)
                and execution[0]["sha256"] == pin("scoped_native_execution.py", generation=generation)):
            matched = True
            if owner_generation == (None if generation == V4_GENERATION else generation):
                return generation
    if matched:
        raise ValueError("SCOPED_NATIVE_RUNTIME:MIXED_GENERATION")
    raise ValueError("SCOPED_NATIVE_RUNTIME:BROKER_RECORDED_SOURCE_GENERATION")


def selected(inputs):
    return recorded_generation(inputs) is not None


def _reader_literal(node, literals):
    """Evaluate source constants without importing or executing source code."""
    if isinstance(node, ast.Name) and node.id in literals:
        return literals[node.id]
    if isinstance(node, ast.BinOp):
        left, right = _reader_literal(node.left, literals), _reader_literal(node.right, literals)
        if isinstance(node.op, ast.LShift):
            return left << right
        if isinstance(node.op, ast.BitOr):
            return left | right
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Mult):
            return left * right
    if isinstance(node, ast.Call) and not node.keywords:
        args = [_reader_literal(arg, literals) for arg in node.args]
        if isinstance(node.func, ast.Name) and node.func.id == "frozenset" and len(args) == 1:
            return frozenset(args[0])
        if (isinstance(node.func, ast.Attribute) and node.func.attr == "replace"
                and len(args) == 2):
            owner = _reader_literal(node.func.value, literals)
            if type(owner) is str and all(type(arg) is str for arg in args):
                return owner.replace(*args)
    return ast.literal_eval(node)


def _reader_binding(node, namespace):
    if isinstance(node, ast.Name):
        return namespace.get(node.id, getattr(builtins, node.id, None))
    if isinstance(node, ast.Attribute):
        return getattr(_reader_binding(node.value, namespace), node.attr)
    raise ValueError("SCOPED_RUNTIME_READER_BINDING")


def _reader_function(value, node, code, namespace, owner):
    decorators = [ast.unparse(item) for item in node.decorator_list]
    descriptor = decorators.pop(0) if decorators and decorators[0] in {
        "staticmethod", "classmethod", "property"} else None
    if descriptor:
        kind = getattr(builtins, descriptor)
        if owner is None or type(value) is not kind:
            raise ValueError("SCOPED_RUNTIME_READER_DESCRIPTOR:" + node.name)
        if descriptor == "property":
            if value.fset is not None or value.fdel is not None:
                raise ValueError("SCOPED_RUNTIME_READER_DESCRIPTOR:" + node.name)
            value = value.fget
        else:
            value = value.__func__
    if not isinstance(value, FunctionType):
        raise ValueError("SCOPED_RUNTIME_READER_LOADED_CODE")
    if decorators:
        helper = next(item for item in contextlib.contextmanager.__code__.co_consts
                      if isinstance(item, CodeType) and item.co_name == "helper")
        wrapped = getattr(value, "__wrapped__", None)
        if (decorators != ["contextmanager"] or namespace.get("contextmanager") is not contextlib.contextmanager
                or value.__code__ != helper or value.__globals__ is not vars(contextlib)
                or not isinstance(wrapped, FunctionType) or value.__defaults__ is not None
                or value.__kwdefaults__ is not None or len(value.__closure__ or ()) != 1
                or value.__closure__[0].cell_contents is not wrapped):
            raise ValueError("SCOPED_RUNTIME_READER_DECORATOR:" + node.name)
        value = wrapped
    if (value.__globals__ is not namespace or value.__code__ != code
            or value.__module__ != namespace["__name__"]):
        raise ValueError("SCOPED_RUNTIME_READER_LOADED_CODE")
    closure = dict(zip(value.__code__.co_freevars, value.__closure__ or ()))
    if closure and (set(closure) != {"__class__"} or closure["__class__"].cell_contents is not owner):
        raise ValueError("SCOPED_RUNTIME_READER_CLOSURE:" + node.name)
    return value


def _reader_defaults(function, node, literals):
    def literal(value):
        return _reader_literal(value, literals)
    defaults = tuple(literal(value) for value in node.args.defaults) or None
    keywords = {arg.arg: literal(value) for arg, value in
                zip(node.args.kwonlyargs, node.args.kw_defaults) if value is not None} or None
    if (function.__defaults__ != defaults or function.__kwdefaults__ != keywords
            or (defaults is not None and any(type(a) is not type(b)
                for a, b in zip(function.__defaults__, defaults)))
            or (keywords is not None and any(type(function.__kwdefaults__[key]) is not type(value)
                for key, value in keywords.items()))):
        raise ValueError("SCOPED_RUNTIME_READER_DEFAULTS:" + node.name)


def _reader_definitions(values, body, code, namespace, literals, owner=None):
    expected = {node.name: node for node in body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    codes = {item.co_name: item for item in code.co_consts if isinstance(item, CodeType)}
    actual = set()
    for name, value in values.items():
        functions = ([value.__func__] if isinstance(value, (classmethod, staticmethod))
                     else [value.fget] if isinstance(value, property) else [value])
        if any(isinstance(item, (FunctionType, type)) and item.__module__ == namespace["__name__"]
               for item in functions):
            actual.add(name)
    if actual != set(expected):
        raise ValueError("SCOPED_RUNTIME_READER_LOADED_CODE")
    for name, node in expected.items():
        value = values[name]
        if isinstance(node, ast.ClassDef):
            bases = tuple(_reader_binding(base, namespace) for base in node.bases) or (object,)
            metaclass = type
            for base in bases:
                if issubclass(type(base), metaclass):
                    metaclass = type(base)
                elif not issubclass(metaclass, type(base)):
                    raise ValueError("SCOPED_RUNTIME_READER_METACLASS:" + name)
            if (type(value) is not metaclass or value.__module__ != namespace["__name__"]
                    or value.__bases__ != bases or node.decorator_list or node.keywords):
                raise ValueError("SCOPED_RUNTIME_READER_CLASS:" + name)
            _reader_definitions(vars(value), node.body, codes[name], namespace, literals, value)
        else:
            function = _reader_function(value, node, codes[name], namespace, owner)
            _reader_defaults(function, node, literals)


def require_reader_implementation(module, path: Path, raw: bytes, expected_sha: str) -> None:
    """Verify a statically imported current or immutable historical reader.

    This consumes already-held bytes, never executes source or loads a module.
    Local functions, class methods and the standard contextmanager wrapper are
    bound to those bytes; imported owners retain their own explicit guards.
    """
    path = Path(path).resolve()
    spec = getattr(module, "__spec__", None)
    if (not getattr(module, "__file__", None) or spec is None or not spec.origin
            or Path(module.__file__).resolve() != path
            or Path(spec.origin).resolve() != path):
        raise ValueError("SCOPED_RUNTIME_READER_ORIGIN")
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("SCOPED_RUNTIME_READER_SOURCE")
    body = ast.parse(raw, filename=str(path)).body
    literals = {}
    mutable = {name for statement in body for node in ast.walk(statement)
               if isinstance(node, ast.Global) for name in node.names}
    for statement in body:
        if not (isinstance(statement, ast.Assign) and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)):
            continue
        name, value = statement.targets[0].id, statement.value
        if name in mutable:
            continue
        try:
            literal = _reader_literal(value, literals)
        except (ValueError, TypeError):
            if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                    and isinstance(value.func.value, ast.Name) and value.func.value.id == "re"
                    and value.func.attr == "compile" and len(value.args) == 1 and not value.keywords):
                regex = re.compile(ast.literal_eval(value.args[0]))
                current = getattr(module, name, None)
                if (not isinstance(current, re.Pattern)
                        or current.pattern != regex.pattern or current.flags != regex.flags):
                    raise ValueError("SCOPED_RUNTIME_READER_CONSTANT:" + name)
            continue
        literals[name] = literal
        current = getattr(module, name, None)
        if type(current) is not type(literal) or current != literal:
            raise ValueError("SCOPED_RUNTIME_READER_CONSTANT:" + name)
    compiled = compile(raw, str(path), "exec", dont_inherit=True)
    _reader_definitions(vars(module), body, compiled, vars(module), literals)


def require_current_reader(module, path: Path, raw: bytes) -> None:
    """Bind the actual static reader to its current catalogue identity."""
    require_reader_implementation(module, path, raw, pin(Path(path).name))
