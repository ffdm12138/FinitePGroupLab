"""Versioned producer boundaries and real private-file mathematical drift checks.

No Lean is launched. The mathematical-input tests use the existing private
publication fixture and real source/basis/planner/SHA readers; they do not pay
the separate native Job/Main chain, kernel replay, semantic review or asset L4.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import artifact_header_inputs as headers
import bounded_metadata
import bounded_inspection_source
import build_input_guards as guards
import build_input_manifest as inputs
import certification_negative_inputs as negative_consumer
import metadata_observer_inputs as observer
import metadata_source
import native_data_contracts as contracts
import negative_source_inputs as negative_source
import owned_native_inputs as native
import theorem_tree
from test_metadata_observer_inputs import ObserverFixture


# Immutable baseline vectors and renderer bytes are inserted below by the
# candidate builder from independently read ACT8/ACT9 installed source.
import base64
import json
import zlib

HISTORICAL_GOLDEN = json.loads(zlib.decompress(base64.b85decode(
'c%1FsTTk0a6u|NCl4mYkdRd9L6harZ3l$CBm8xpwIFn?GV`qJVqN?A0$4;C=$=Df_fSvsNfJ!@dPVDhHzf<7!%a7KT^82mB)`w2}Oq`s4=(KiPu@equtpD&P2(R`d8AU4a_kAZ;*K${0tG@JIxjRtb<0O>(K`)ZwwG8(>>G=BSNf->2CtHVp;(7X0Cmuzu!!NBk2)t<D4T7+*^tpm?zn3VlFT%w4_0f~t^pzK{i3<N#gfa?}(3P`gZr~5p@b0?3I2d~iPcYCiis@N~i4*E`y*Mzwm=mc;DF0ge`qNv}GUdlI43kML^*N<}Yx=qcz7En2^i?t*mcNz%5*fupe@x_Z?^;Z6Oz~pnPm)-S9bXOf=}l|(9UKTZ80&R?F}sgtYbVN^zQKHBm<|YTe0@c}1-<ml{lv`<(!Y%ZH}I?u>N)O}^!w$<=$#OUf#;dGmlL|9gKX_sj(ajR?zD7s|GMN};9i+l4nqB^N`}Ho;!zN)*m%q5E7LfYpJdn3v^aeh_0qBn7P-Mhzx#=!`r<}E+QCgE+>zrCrReETl|PJ%_V^_5lxqw)(jScX*Dd(FD0XxJcTb*P&)syP4o;<M!*j0W?tFuOi-P<QvrRaAfGZ@VuRnLzndDmM|D1J>MRw-DI_=}mg*a|^+v4=><7M}g`23<p3M2)R0!e`@N`Z@RV5|m?8;g;2`uh508{K#p=d0Ct5`?iBhR$SEv^V|~BNY`r?XFBusod!^5IfP;bl2$@F>WOlr%53xxRm!!n%&ak$Gfj0ooC(ITd8-U_`B0>XH|kyL8+irP%0=D&sQoQt{ThO={vC_@?>6eoq9py_w_c)k1JcJ{AeQGG}F$C#KWcWNa_tT7I7$-eBZNJm%K=Nsmha2y=&!J=Uuyd`nf}`q*hWZsg=}9YUT6Q%Cg129A-JQ<SHyas0rox?d9o*V{y?rI=?uk8dHs_##CdfG1Yiet8rNZFMCe&)%vN)%Uit*{Kt#)<IAJY#k{y5P~0i*6nBa{#hv1AUEG%}!H+JgrbT%|6Dn9Hxn}jlc*^`)On0+L&l}GZL&J*tONu&0ouW=rr>IlZDe8uzzTkE_X%X?A^u@pFjN?0ABkTVw>Ob|L`cM6*{!{;{|BtW#rex<YbD{1nEx7^{&+&boEN1U5E8>kL$ZH4!K_CbOfglhBf@}mqiV|LbtTILvT(Rs4xwEjzUtxIzZ{Q8Qfj965-oP7pQ^Ffl%+t$Unop<8vR5d4W+Leg{t)uJbdzkOl|8WeUDmfG7R4EIx>WC6;X3Zf7(sex)3lP-`SA9)03M6H_WO?bTTARd^G=kn^UlY2VUSFsy_4BJyLh#C9;%@Z%X_Oogtw>Ti6_T0HOxukXZ6<cS`C|Mb~o3E6e{MeE2ELf5LlF#rpxl;vDyNLKoKYceFlNvONjfw65{?63GvCZZu3X1k(0^E<YaPkVNRyMU#7orY~^a|%r|NmwTs$C?V@(^Z_|(cdHu!~@1_o+qj*!iDc%%siZ{i(0mF70>w|_)#e)a%03N^tcmNL?z=N_>T;coQ8Y_+lj_E@iXajAa4YYwaw(GmxH%A%upBsoWPzK6C87Ko~Y?m??+%D74(rpe%>OaU3kN^@u0!RP}AOR%x{o(%2F;V>|D`Fx{go!W_Cc;FRsJ<pDN?nf~c(gg*s{g1*yoI;$7T&^JcnfcBr?*ToZ`Xjy6|1v!sQ7jE<eHylt0`x*G@K@l*5Qv<q%XqQ$-`)0bWcy(N8SABZu`^wdq-zjN{>r7oGH$9O>VW`Z7lTxFLqkd$T@iZMjzum@>lEUPAj`DC2?eH)*MGTy_&zsS{%~v%bzB?NXE%zxyZ7mYmMq>-TNGR2YLs3hiB*=7-_%0j-#|rmljZ)a<*)Nu~5zvh{-%%4>MsV%!HXR6K29p+hV2-`B&QN;}}3=IU3DV9YG^#1dX5(G=fIZ2pYEpjb)2hFvAO%mb=tAO%#^GQdkO0VJR$yrLYv1)_Alm(k++n!YQ^W7v-W{l#6mvF3Lr@jZ*Hm{9F~ft)SbN=oa0gTXc(V(Ji_~x9GN>x?OO)Oj84Za0Ljz0>VHT2m@gt41|F&5C+1Hhp;Kx`A;`K3yW8<_-ibV#j!XR$KqHVi(_#tj>YRe$`<EWaQ+*dkMnUp&d2#UALrwIoR9PC?R-<r+x1^o(Cw^k{`1@O%d=yBj``vAJSB0^^Vml<rK$`|BFdN1fzg4{fzg4{fzg50s{`AHan!$8;d(i@;>c>8Ya0j7wT}wt;#{1Ib8#-t-BRbS=xZ38F+scDl&&^q8%f*7fu!xDLefYYNh4__jiizEx+Gnez&Cp6cfE0LKNuXC+r|OR?V|$bz#NzZb6^h48x8Yq`DS`R{#>)n0l94)fZRSRKn}<OIUon*fE<uF0OSj9SMx`!H_Yy(<JYmfZ5-I$J}T^v-LX4%$L`o2yKk1=P07w@8hqp1hti4hv=6p%&_38lMf*VeK>I-ZK>I-ZK>I-Zu;TWiDB*3-0Q-iuCZ$8}X-#b7pf$0Niq?eIgw}-Cgw}-Cgw}-Cq(QBTDQ0Hw)1cWmXcgy`o}B)x&oDpuL626K-bmNfSdR6UEQw{lj$W;1y&ByS-4Wdp-4Wdp-O*-EH>xDm2T<Ak|2nGL98iQ>Egpnw8x=xDs0bCIB2<LBSwdaI*AYPPy5?&F-fHmxUfZYuFW?2dfEVxrUcO<)Vy-37UB%o=pj#~-plcfy&;`0c7w7_ApbK=@GcOVouVNk~Cax9_Cbo?V6JugbjEONZCdR}Y@zaX1d|h)EVR^N9V7YBnupE}da##+_VL2?{2$mNmymibsg#4?RUkLfD#RK_mqk{a9AM!(f$Pf7;Kjdd_;4HP+&JCpTSw-X1K0E4s>YiT+rnWB=2mOwHRCSu#uA><_k<8MI{9e{Y-&;#pNLNT#NLNT#NLNT#NLNT#SjVogxzpqqV$-U<{Q5t2g(>3'
)))

ANCESTOR_V2_V6_GOLDEN = {'header_data': {'basis': {'bytes': 1, 'path': 'work/session/vector/basis.json', 'sha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'phase_context': {'bytes': 1, 'path': 'work/session/vector/phase_context.json', 'sha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'producer': {'bytes': 1, 'path': 'work/session/vector/producer.json', 'sha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'query': {'bytes': 1, 'path': 'work/session/vector/query.json', 'sha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'reader_setup': {'bytes': 1, 'path': 'work/session/vector/reader_setup.json', 'sha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'reader_toolchain': {'bytes': 1, 'path': 'work/session/vector/reader_toolchain.json', 'sha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'root_scope': {'bytes': 1, 'path': 'work/session/vector/root_scope.json', 'sha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'schema': 'LEAN_ANCESTOR_DATA_TASK_INPUTS_V2'}, 'kind': 'LEAN_FILE', 'paths': ['tools/coordinator/build_runner.py', 'tools/coordinator/builds.py', 'tools/coordinator/build_resources.py', 'config/coordinator.toml', 'tools/coordinator/full_build_guard_r12.py', 'tools/coordinator/basis_inventory.py', 'tools/coordinator/interrupted_generation_recovery.py', 'tools/coordinator/build_request_queue.py', 'tools/coordinator/build_resource_native.py', 'tools/coordinator/build_input_manifest.py', 'tools/coordinator/leaf_command_profile.py', 'tools/coordinator/leaf_compilation_evidence.py', 'tools/coordinator/owned_job_production_protocol.py', 'tools/coordinator/owned_job_production_backend.py', 'tools/coordinator/owned_job_controller.py', 'tools/coordinator/arch2_job_members.py', 'tools/coordinator/lean_resource_lock.py', 'tools/coordinator/frontier_authority.py', 'tools/coordinator/frontier_continuation.py', 'tools/coordinator/worker_protocol.py', 'tools/coordinator/scoped_paid_windows_change_bindings_r12.py', 'tools/coordinator/policy.py', 'tools/coordinator/store.py', 'tools/coordinator/core.py', 'tools/coordinator/stage_policy.py', 'lean-toolchain', 'lake-manifest.json', 'lakefile.toml', 'tools/coordinator/artifact_header_inputs.py', 'tools/coordinator/artifact_import_graph.py', 'tools/coordinator/arch7_history.py', 'tools/coordinator/certification_task_contract.py', 'tools/coordinator/literature.py', 'tools/coordinator/certification_scope.py', 'tools/coordinator/build_dispatch.py', 'tools/coordinator/metadata_observer_inputs.py', 'tools/coordinator/bounded_metadata.py', 'tools/coordinator/bounded_inspector.lean', 'tools/coordinator/theorem_tree.py', 'tools/coordinator/certification_negative_inputs.py', 'tools/coordinator/build_request_protocol.py', 'tools/coordinator/build_records.py', 'tools/coordinator/build_evidence_io.py', 'tools/coordinator/build_input_guards.py', 'tools/coordinator/windows_file_identity.py', 'tools/coordinator/maintenance_journal.py', 'tools/coordinator/owned_native_inputs.py', 'tools/coordinator/owned_native_records.py', 'tools/coordinator/planning_input_paths.py', 'tools/coordinator/frontier_admission_io.py', 'tools/coordinator/task_admission_identity.py', 'tools/coordinator/owned_build_authority.py', 'tools/coordinator/build_task_scope.py', 'tools/coordinator/self0_execution_contract.py', 'tools/coordinator/build_intent_policy.py', 'tools/coordinator/build_neg_cache.py', 'tools/coordinator/ancestor_query_contract.py', 'work/session/vector/basis.json', 'work/session/vector/query.json', 'work/session/vector/reader_toolchain.json', 'work/session/vector/reader_setup.json', 'work/session/vector/producer.json', 'work/session/vector/phase_context.json', 'work/session/vector/root_scope.json', 'work/session/vector/bounded_inspector.lean'], 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V6', 'target': 'work/session/vector/bounded_inspector.lean'}

RENDERER_GOLDEN = [{'kind': 'metadata', 'query': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'FinitePGroups.Fixture', 'fqns': ['FinitePGroups.Fixture.result'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 67108864, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}, 'scope': ['FinitePGroups.Fixture', 'Init', 'Lean'], 'bytes': 15669, 'sha256': '8dd8295826767692084726662382595f12fe747f23c38e8ebd3d89f99cb45017'}, {'kind': 'metadata', 'query': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V2', 'target_module': 'FinitePGroups.Fixture', 'fqns': ['FinitePGroups.Fixture.result'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 67108864, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}, 'semantic_inspection': {'schema': 'LEAN_BOUND_SEMANTIC_INSPECTION_V1', 'exports': ['FinitePGroups.Fixture.Definition', 'FinitePGroups.Fixture.result'], 'scope_modules': ['FinitePGroups.Fixture'], 'limits': {'max_batch_bytes': 8388608, 'max_declarations': 4096, 'max_dependencies': 10000, 'max_expression_nodes': 500000, 'max_record_bytes': 4194304, 'max_type_depth': 512, 'max_type_nodes': 200000, 'pp_steps': 100000, 'recursion_depth': 2048}, 'encoding': 'SPLIT_STRING_NAMES_V1'}}, 'scope': ['FinitePGroups.Fixture', 'Init', 'Lean'], 'bytes': 21829, 'sha256': '8061fc07fa2fa3d4d2e22207a1d641636ae44ae8991e980ee64977d9f154018d'}, {'kind': 'metadata', 'query': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V3', 'target_module': 'FinitePGroups.Fixture', 'fqns': ['FinitePGroups.Fixture.result'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 67108864, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}, 'semantic_inspection': {'schema': 'LEAN_BOUND_SEMANTIC_INSPECTION_V1', 'exports': ['FinitePGroups.Fixture.Definition', 'FinitePGroups.Fixture.result'], 'scope_modules': ['FinitePGroups.Fixture'], 'limits': {'max_batch_bytes': 8388608, 'max_declarations': 4096, 'max_dependencies': 10000, 'max_expression_nodes': 500000, 'max_record_bytes': 4194304, 'max_type_depth': 512, 'max_type_nodes': 200000, 'pp_steps': 100000, 'recursion_depth': 2048}, 'encoding': 'SPLIT_STRING_NAMES_V1'}}, 'scope': ['FinitePGroups.Fixture', 'Init', 'Lean'], 'bytes': 22493, 'sha256': '1e83e1249ee43aa9970f426d2d5a2e703c0911ea8ff5b0a573d6999cffc1af84'}, {'kind': 'negative', 'query': {'schema': 'LEAN_FIXED_NEGATIVE_QUERY_V1', 'purpose': 'COLLECT', 'cases': {'SORRY': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'Main', 'fqns': ['FPG.CertificationNegative.bySorry'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 16777216, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}, 'CUSTOM_AXIOM': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'Main', 'fqns': ['FPG.CertificationNegative.byCustomAxiom'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 16777216, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}, 'EXTRA_PREMISE': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'Main', 'fqns': ['FPG.CertificationNegative.FrozenPremise', 'FPG.CertificationNegative.premiseCounterexample', 'FPG.CertificationNegative.premiseDrift'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 16777216, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}, 'EXACT_ORDER': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'Main', 'fqns': ['FPG.CertificationNegative.FrozenExactOrder', 'FPG.CertificationNegative.exactOrderCounterexample', 'FPG.CertificationNegative.exactOrderDrift'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 16777216, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}}, 'mathematical_acceptance': False, 'scope': 'FIXED_NEGATIVE_FIXTURE_NEVER_MATHEMATICAL_ACCEPTANCE'}, 'scope': ['Init', 'Lean', 'Main'], 'bytes': 37515, 'sha256': '6f4ae6917a37ed030e4ca14418ed4e8c40857a38495218ae0b87a8d06bdcbc6d'}, {'kind': 'negative', 'query': {'schema': 'LEAN_FIXED_NEGATIVE_QUERY_V1', 'purpose': 'HASH_MISMATCH', 'cases': {'SORRY': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'Main', 'fqns': ['FPG.CertificationNegative.bySorry'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 16777216, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}, 'CUSTOM_AXIOM': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'Main', 'fqns': ['FPG.CertificationNegative.byCustomAxiom'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 16777216, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}, 'EXTRA_PREMISE': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'Main', 'fqns': ['FPG.CertificationNegative.FrozenPremise', 'FPG.CertificationNegative.premiseCounterexample', 'FPG.CertificationNegative.premiseDrift'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 16777216, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}, 'EXACT_ORDER': {'schema': 'LEAN_BOUNDED_METADATA_QUERY_V1', 'target_module': 'Main', 'fqns': ['FPG.CertificationNegative.FrozenExactOrder', 'FPG.CertificationNegative.exactOrderCounterexample', 'FPG.CertificationNegative.exactOrderDrift'], 'limits': {'max_declarations': 100000, 'max_expression_nodes': 500000, 'max_total_expression_nodes': 16000000, 'max_type_nodes': 200000, 'max_type_depth': 512, 'max_record_bytes': 4194304, 'max_batch_bytes': 16777216, 'max_dependencies': 10000, 'max_total_dependencies': 2000000, 'pp_steps': 100000, 'recursion_depth': 2048}}}, 'mathematical_acceptance': False, 'scope': 'FIXED_NEGATIVE_FIXTURE_NEVER_MATHEMATICAL_ACCEPTANCE'}, 'scope': ['Init', 'Lean', 'Main'], 'bytes': 37515, 'sha256': '6f4ae6917a37ed030e4ca14418ed4e8c40857a38495218ae0b87a8d06bdcbc6d'}]



def reference(path):
    return {"path": path, "bytes": 1, "sha256": "a" * 64}


def binding(schema):
    fields = {
        contracts.HEADER_TASK_SCHEMA: contracts.HEADER_REFERENCE_FIELDS,
        contracts.METADATA_TASK_SCHEMA: contracts.METADATA_REFERENCE_FIELDS,
        contracts.NEGATIVE_TASK_SCHEMA: contracts.NEGATIVE_REFERENCE_FIELDS,
        contracts.ANCESTOR_TASK_SCHEMA: contracts.ANCESTOR_REFERENCE_FIELDS,
        contracts.ANCESTOR_ROOT_TASK_SCHEMA: contracts.ANCESTOR_ROOT_REFERENCE_FIELDS,
    }[schema]
    return {"schema": schema, **{key: reference("work/session/vector/" + key + ".json")
                                for key in fields}}


class NativeProfileTests(unittest.TestCase):
    def test_all_46_historical_vectors_keep_complete_membership_and_order(self):
        for case in [*HISTORICAL_GOLDEN, ANCESTOR_V2_V6_GOLDEN]:
            with self.subTest(profile=case["profile"], kind=case["kind"],
                              schema=case.get("header_data", {}).get("schema")):
                kwargs = {key: case[key] for key in ("certification", "header_data") if key in case}
                self.assertEqual(list(native._owned_lean_inputs(case["kind"], case["target"],
                    input_profile=case["profile"], **kwargs)), case["paths"])

    def test_private_historical_dispatch_cannot_interpret_v7_or_future_profile(self):
        for profile in ("OWNED_LEAN_PRODUCER_INPUTS_V7", "OWNED_LEAN_PRODUCER_INPUTS_V8", "", True):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "INPUT_PROFILE_SCOPE"):
                native._historical_owned_lean_inputs("LEAN_FILE", "work/session/vector/target.lean",
                                                     input_profile=profile)

    def test_v7_leaf_has_execution_contracts_but_no_data_generator_or_output_parser(self):
        paths = native._owned_lean_inputs("LAKE_MODULE", "FinitePGroups.Fixture",
                                          input_profile="OWNED_LEAN_PRODUCER_INPUTS_V7")
        for name in ("native_data_contracts", "bounded_inspection_source", "bounded_inspection_contract",
                     "owned_build_authority", "build_input_guards", "owned_native_records"):
            self.assertIn("tools/coordinator/" + name + ".py", paths)
        for name in ("metadata_observer_inputs", "metadata_source", "negative_source_inputs",
                     "ancestor_query_contract", "artifact_header_inputs", "bounded_metadata",
                     "certification_negative_inputs", "theorem_tree", "certification_observe"):
            self.assertNotIn("tools/coordinator/" + name + ".py", paths)
        self.assertNotIn("tools/coordinator/bounded_inspector.lean", paths)
        self.assertEqual(paths[-1], "FinitePGroups/Fixture.lean")
        self.assertEqual(len(paths), len(set(paths)))

    def test_v7_typed_modes_pin_actual_source_owners_and_the_exact_signed_references(self):
        for schema in (contracts.HEADER_TASK_SCHEMA, contracts.METADATA_TASK_SCHEMA,
                       contracts.NEGATIVE_TASK_SCHEMA, *sorted(contracts.ANCESTOR_TASK_SCHEMAS)):
            value = binding(schema)
            target = "work/session/vector/bounded_inspector.lean"
            paths = native._owned_lean_inputs("LEAN_FILE", target, header_data=value,
                                             input_profile="OWNED_LEAN_PRODUCER_INPUTS_V7")
            with self.subTest(schema=schema):
                self.assertEqual(paths[-1], target)
                self.assertEqual(len(paths), len(set(paths)))
                for field in contracts.reference_fields(value):
                    self.assertIn(value[field]["path"], paths)
                if schema in {contracts.METADATA_TASK_SCHEMA, *contracts.ANCESTOR_TASK_SCHEMAS}:
                    for name in ("metadata_observer_inputs", "metadata_source", "ancestor_query_contract"):
                        self.assertIn("tools/coordinator/" + name + ".py", paths)
                if schema == contracts.NEGATIVE_TASK_SCHEMA:
                    self.assertIn("tools/coordinator/negative_source_inputs.py", paths)
                    self.assertIn("tools/coordinator/metadata_source.py", paths)
                else:
                    self.assertNotIn("tools/coordinator/negative_source_inputs.py", paths)
                self.assertEqual("tools/coordinator/bounded_inspector.lean" in paths,
                    schema in {contracts.METADATA_TASK_SCHEMA, contracts.NEGATIVE_TASK_SCHEMA})

    def test_no_v7_mode_pins_output_parsers_or_readonly_review_consumers(self):
        for value in (None, *(binding(s) for s in (contracts.HEADER_TASK_SCHEMA,
                contracts.METADATA_TASK_SCHEMA, contracts.NEGATIVE_TASK_SCHEMA,
                *sorted(contracts.ANCESTOR_TASK_SCHEMAS)))):
            paths = native._owned_lean_inputs("LEAN_FILE", "work/session/vector/bounded_inspector.lean",
                header_data=value, input_profile="OWNED_LEAN_PRODUCER_INPUTS_V7")
            for name in ("bounded_metadata", "theorem_tree", "certification_negative_inputs",
                         "certification_negative", "certification_service", "certification_observe",
                         "owned_native_evidence", "owned_job_evidence", "negative_review_acceptance"):
                with self.subTest(schema=value and value["schema"], module=name):
                    self.assertNotIn("tools/coordinator/" + name + ".py", paths)

    def test_ancestor_v1_v2_admit_only_explicit_v6_v7_v8_generations(self):
        for schema in sorted(contracts.ANCESTOR_TASK_SCHEMAS):
            for version in range(2, 10):
                self.assertEqual(contracts.input_profile_allows({"schema": schema},
                    "OWNED_LEAN_PRODUCER_INPUTS_V" + str(version)), version in {6, 7, 8})


class TypedRecordedRecipeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="native-record-shapes-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        home = self.root / "elan"
        suffix = ".exe" if os.name == "nt" else ""
        pin = "leanprover/lean4:v4.34.0-rc1"
        self.toolchain = {"pinned": pin, "pin": reference("lean-toolchain"), "elan_home": str(home),
            "exe_suffix": suffix, "tools": {name: {**reference("unused"), "path": str(
                home / "toolchains" / "leanprover--lean4---v4.34.0-rc1" / "bin" / (name + suffix))}
                for name in ("lake", "lean")}}
        self.source = reference("work/session/vector/bounded_inspector.lean")
        self.job = {"build_id": "B-shapes", "build_kind": "LEAN_FILE",
            "validated_target": self.source["path"], "source_fingerprint": self.source["sha256"]}

    def recorded(self, value):
        return contracts.recipe(self.root, self.source, value, self.job["build_id"], self.toolchain)

    def test_each_typed_public_entry_keeps_its_real_valid_recipe_and_shared_error_identity(self):
        self.assertIs(headers.HeaderInputError, contracts.HeaderInputError)
        for schema in (contracts.HEADER_TASK_SCHEMA, contracts.NEGATIVE_TASK_SCHEMA,
                       contracts.METADATA_TASK_SCHEMA, *sorted(contracts.ANCESTOR_TASK_SCHEMAS)):
            value = binding(schema)
            api = (headers if schema == contracts.HEADER_TASK_SCHEMA else negative_source
                   if schema == contracts.NEGATIVE_TASK_SCHEMA else observer)
            recorded = self.recorded(value)
            with self.subTest(schema=schema):
                self.assertEqual(api.recorded_recipe(self.root, self.job, value, recorded), recorded)

    def test_header_public_recipe_rejects_other_protocols_before_generic_core(self):
        for schema in (contracts.METADATA_TASK_SCHEMA, contracts.NEGATIVE_TASK_SCHEMA,
                       *sorted(contracts.ANCESTOR_TASK_SCHEMAS)):
            value = binding(schema)
            with self.subTest(schema=schema), self.assertRaisesRegex(contracts.HeaderInputError,
                    "ARTIFACT_HEADER_INPUTS:TASK_BINDING_FIELDS"):
                headers.recorded_recipe(self.root, self.job, value, self.recorded(value))

    def test_negative_public_recipe_rejects_other_protocols_before_generic_core(self):
        for schema in (contracts.HEADER_TASK_SCHEMA, contracts.METADATA_TASK_SCHEMA,
                       *sorted(contracts.ANCESTOR_TASK_SCHEMAS)):
            value = binding(schema)
            with self.subTest(schema=schema), self.assertRaisesRegex(ValueError,
                    "FIXED_NEGATIVE_INPUTS:FIXED_TASK_BINDING"):
                negative_source.recorded_recipe(self.root, self.job, value, self.recorded(value))

    def test_observer_public_recipe_rejects_header_and_negative_protocols(self):
        for schema in (contracts.HEADER_TASK_SCHEMA, contracts.NEGATIVE_TASK_SCHEMA):
            value = binding(schema)
            with self.subTest(schema=schema), self.assertRaisesRegex(ValueError,
                    "METADATA_OBSERVER_INPUTS:TASK_BINDING_FIELDS"):
                observer.recorded_recipe(self.root, self.job, value, self.recorded(value))

    def test_v2_root_scope_is_required_and_never_silently_accepted_by_v1(self):
        value = binding(contracts.ANCESTOR_ROOT_TASK_SCHEMA)
        changed = copy.deepcopy(value)
        del changed["root_scope"]
        with self.assertRaisesRegex(ValueError, "ANCESTOR_BINDING_FIELDS"):
            contracts.ancestor_binding(changed)
        changed = {**value, "schema": contracts.ANCESTOR_TASK_SCHEMA}
        with self.assertRaisesRegex(ValueError, "ANCESTOR_BINDING_FIELDS"):
            contracts.ancestor_binding(changed)

    def test_real_guard_dispatch_preserves_v1_and_v2_reference_fields_and_native_planner(self):
        for schema, fields in ((contracts.ANCESTOR_TASK_SCHEMA, contracts.ANCESTOR_REFERENCE_FIELDS),
                              (contracts.ANCESTOR_ROOT_TASK_SCHEMA, contracts.ANCESTOR_ROOT_REFERENCE_FIELDS)):
            api = guards._owned_lean_data_api(binding(schema))
            self.assertEqual(api.REFERENCE_FIELDS, fields)
            self.assertIs(api._native_plan, observer._native_plan)
            self.assertIs(api.validate_ancestor_phase_ledger, observer.validate_ancestor_phase_ledger)


class ProducerImportAndSourceTests(unittest.TestCase):
    def import_probe(self, module):
        folder = Path(__file__).resolve().parent
        script = "import sys,json;sys.path.insert(0,sys.argv[1]);__import__(sys.argv[2]);print(json.dumps(sorted(sys.modules)))"
        result = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", script, str(folder), module],
            capture_output=True, text=True, check=True, timeout=30)
        return set(json.loads(result.stdout))

    def assert_no_consumers(self, module, extra=()):
        loaded = self.import_probe(module)
        forbidden = {"theorem_tree", "bounded_metadata", "certification_negative_inputs",
            "certification_negative", "certification_observe", "certification_service", *extra}
        self.assertFalse(loaded & forbidden, (module, sorted(loaded & forbidden)))

    def test_historical_reader_imports_no_current_producer_or_acceptance_layer(self):
        self.assert_no_consumers("owned_native_evidence", {"builds", "build_runner", "build_input_guards",
            "metadata_observer_inputs", "metadata_source", "negative_source_inputs", "ancestor_query_contract"})

    def test_generic_guard_and_runner_do_not_load_unselected_data_producers(self):
        for module in ("build_input_guards", "build_runner"):
            with self.subTest(module=module):
                self.assert_no_consumers(module, {"builds", "metadata_observer_inputs", "metadata_source",
                    "negative_source_inputs", "ancestor_query_contract", "artifact_header_inputs"})

    def test_typed_source_owners_import_no_output_parser_or_acceptance_layer(self):
        for module in ("metadata_source", "negative_source_inputs", "metadata_observer_inputs"):
            with self.subTest(module=module):
                self.assert_no_consumers(module)

    def test_original_metadata_and_fixed_negative_sources_keep_exact_golden_bytes(self):
        for case in RENDERER_GOLDEN:
            api = metadata_source if case["kind"] == "metadata" else negative_source
            raw = api.render_source(query_value=case["query"], scope_modules=case["scope"]).encode("utf-8")
            self.assertEqual(len(raw), case["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), case["sha256"])
        self.assertIs(bounded_metadata.render_source, metadata_source.render_source)
        self.assertIs(negative_consumer.render_source, negative_source.render_source)
        self.assertIs(theorem_tree.render_inspector, bounded_inspection_source.render_inspector)


class ActualMathematicalInputTests(ObserverFixture):
    """Real private source/publication/planner/SHA checks; native authority unpaid."""
    def setUp(self):
        super().setUp()
        selected = self.plan()
        recipe = observer.execution_recipe(self.root, selected, build_id="B-math-inputs")
        self.recipe = recipe
        summary = observer._observation_summary(self.root, selected, recipe=recipe)
        marker_path = self.root / recipe["workspace"] / ".owner.json"
        self.files.write(marker_path, inputs.canonical(contracts.workspace_marker(self.binding, recipe)))
        self.control_path = self.root / "tools/coordinator/builds.py"
        self.consumer_path = self.root / "tools/coordinator/bounded_metadata.py"
        self.files.write(self.control_path, b"original execution controller\n")
        self.files.write(self.consumer_path, b"original output parser\n")
        retained = [inputs.root_reference(self.root, self.root / p) for p in
            ("lean-toolchain", "lake-manifest.json", "lakefile.toml", self.source_ref["path"],
             "tools/coordinator/builds.py", "tools/coordinator/bounded_metadata.py")]
        raw_ref = self.document("original-observation-envelope.json", {"fixture": "native authority is not paid here"})
        self.native_row = {"class": "B1", "build_kind": "LEAN_FILE", "state": "DONE", "exit_code": 0,
            "validated_target": self.source_ref["path"], "source_fingerprint": self.source_ref["sha256"]}
        subject = {"inputs_before": retained, "metadata_recipe": recipe,
                   "metadata_workspace": inputs.root_reference(self.root, marker_path)}
        self.native_evidence = {"header_data": copy.deepcopy(self.binding),
            "metadata": {"subject": subject, "metadata_data_observation": copy.deepcopy(summary)},
            "controller": {"metadata_data_observation": copy.deepcopy(summary)}, "checked": [raw_ref]}

    def consume(self):
        return observer.verify_recorded_metadata_inputs(self.root, self.native_row, self.native_evidence)

    def test_actual_full_planner_preserves_fixed_math_after_control_and_consumer_revision(self):
        self.control_path.write_bytes(b"revised liveness/controller implementation\n")
        self.consumer_path.write_bytes(b"revised JSON/output parser implementation\n")
        observed = self.consume()
        self.assertFalse(observed["native_input_interval_qualified"])
        self.assertFalse(observed["compilation_closure_qualified"])
        self.assertFalse(observed["parent_l2_qualified"])
        self.assertFalse(observed["mathematical_acceptance"])

    def test_actual_fixed_observer_source_mutation_is_rejected(self):
        path = self.root / self.source_ref["path"]
        before = path.stat()
        raw = path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_actual_published_leaf_source_change_is_rejected(self):
        self.files.source.write_bytes(self.files.source.read_bytes() + b"-- changed mathematical input\n")
        with self.assertRaises(ValueError):
            self.consume()

    def test_actual_lock_and_toolchain_binary_changes_are_rejected(self):
        paths = [self.root / "lean-toolchain", self.root / "lake-manifest.json", self.root / "lakefile.toml",
                 Path(self.recipe["toolchain"]["tools"]["lean"]["path"])]
        for path in paths:
            raw = path.read_bytes()
            before = path.stat()
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.subTest(path=str(path)), self.assertRaises(ValueError):
                self.consume()
            path.write_bytes(raw)

    def test_actual_dependency_artifact_mutation_is_rejected_despite_restored_size_and_mtime(self):
        ref = self.basis["modules"]["Mathlib.Basic"]["artifacts"][0]
        path = inputs.resolve_file(self.root, self.files.pinned, ref)
        raw, before = path.read_bytes(), path.stat()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaises(ValueError):
            self.consume()

    def test_actual_query_or_closure_cannot_be_rebound_to_hide_semantic_drift(self):
        value = copy.deepcopy(self.basis)
        del value["modules"]["Mathlib.Basic"]
        changed = self.document("changed-basis.json", value)
        self.native_evidence["header_data"]["basis"] = changed
        with self.assertRaisesRegex(ValueError, "EXACT_DERIVED_METADATA_BASIS"):
            self.consume()


if __name__ == "__main__":
    unittest.main()
