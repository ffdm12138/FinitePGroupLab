from contextlib import contextmanager
import hashlib
import json
import mmap
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import builds
import performance_resource_scheduling_r122 as scheduling
import scoped_ordinary_record_inputs_r122 as reader
import scoped_parent_setup_r12 as parent
from test_theorem_tree_leaf import LeafFixture
import theorem_tree_leaf as leaf


@unittest.skipUnless(os.name=="nt","requires native Windows NTFS change witnesses")
class OrdinaryPublicationTests(LeafFixture):
    def setUp(self):
        super().setUp()
        self.bid="B-20261118T092515Z-57707cb3"
        self.job["build_id"]=self.bid
        self.evidence,self.outputs=leaf.paths(self.root,self.bid,self.module)
        self.wait=leaf.persist(self.root,self.root/".coord/build_exit"/(self.bid+".ordinary.wait.json"),
                               leaf.canonical({"fixture":"native read witness only"}))
        self.prepare()
        self.outputs_write(module_system=False)
        self.finish()
        self.expected=self.validate()
        self.assertTrue(self.expected["current"])
        (self.root/"tools/coordinator").mkdir(parents=True)
        self.conn=sqlite3.connect(self.root/".coord/state.sqlite")
        self.addCleanup(self.conn.close)
        self.conn.execute("create table builds(build_id text,state text,tokens integer)")
        self.conn.commit()
        self.args=(self.root,self.job,self.prepared["reference"],self.ref,self.subject,self.wait,0)

    @contextmanager
    def scope(self):
        with scheduling.heavy_verification(self.root,self.conn,operation="PAID_SCAN") as check:
            with parent.publication_read(self.root),reader.held_ordinary_record_scope(self.root,check_budget=check) as view:
                self.assertTrue(view.enabled)
                yield view

    def read(self):
        return reader.selected(self.root,leaf.validate_recorded)(*self.args,require_output=True)

    def test_verified_result_and_mutable_returns(self):
        with self.scope() as scope:
            first=self.read()
            self.assertEqual(first,self.expected)
            first["outputs"]["olean"]["binding"]["bytes"]=7
            hot=self.read()
            self.assertEqual(hot,self.expected)
            hot["source"]["sha256"]="0"*64
            self.assertEqual(self.read(),self.expected)
            report=scope.verify_for_commit()
            self.assertEqual((report["cold"],report["hits"],report["certified"]),(1,2,1))
        self.assertTrue(scope.closed)
        self.assertIs(reader.selected(self.root,leaf.validate_recorded),leaf.validate_recorded)

    def test_saved_callable_cannot_cross_root_or_owner(self):
        with self.scope() as scope,tempfile.TemporaryDirectory() as other:
            evaluate=reader.selected(self.root,leaf.validate_recorded)
            self.assertEqual(evaluate(*self.args),self.expected)
            with self.assertRaisesRegex(ValueError,"CALL_ROOT"):
                evaluate(Path(other),*self.args[1:])
            self.assertEqual(scope.stats["hits"],0)
            scope.verify_for_commit()
        with self.assertRaisesRegex(ValueError,"OWNER_LOST"):
            evaluate(*self.args)

    def test_changed_args_run_original_and_preserve_errors(self):
        with self.scope() as scope:
            self.read()
            altered=list(self.args);altered[4]="f"*64
            with self.assertRaises(ValueError):
                reader.selected(self.root,leaf.validate_recorded)(*altered)
            actual_args=list(self.args);actual_args[3]=None;actual_args[6]=17
            observed=reader.selected(self.root,leaf.validate_recorded)(*actual_args,require_output=False)
            self.assertEqual(observed,leaf.validate_recorded(*actual_args,require_output=False))
            self.assertEqual(scope.stats["hits"],0)

    def test_real_transient_absent_part_and_post_original_rejection(self):
        for when in ("before_second","inside_original"):
            optional=self.outputs["olean.server"]
            def disturb():
                optional.write_bytes(b"new")
                optional.unlink()
            with self.subTest(when=when),self.scope() as scope:
                if when=="before_second":
                    self.read()
                    disturb()
                else:
                    def hook(frame,event,ret):
                        if frame.f_code is leaf.validate_recorded.__code__ and event=="return":
                            disturb()
                    sys.setprofile(hook)
                try:
                    with self.assertRaisesRegex(ValueError,"NAMESPACE_CHANGED|JOURNAL_CHANGE"):
                        self.read()
                finally:
                    sys.setprofile(None)
                with self.assertRaisesRegex(ValueError,"OWNER_LOST"):scope.verify_for_commit()

    def test_post_original_resource_loss_refuses(self):
        with self.assertRaisesRegex(scheduling.ResourceDeferred,"RESOURCE_STOP"),self.scope() as scope:
            def hook(frame,event,ret):
                if frame.f_code is leaf.validate_recorded.__code__ and event=="return":
                    scope.callback.__self__.reason="PAID_SCAN_TEST_RESOURCE_STOP"
            sys.setprofile(hook)
            try:
                with self.assertRaisesRegex(Exception,"RESOURCE_STOP"):self.read()
            finally:
                sys.setprofile(None)
            with self.assertRaisesRegex(ValueError,"OWNER_LOST"):scope.verify_for_commit()

    def test_open_writable_alias_declines_and_current_bytes_remain_original(self):
        alias=self.root/"alias"
        os.link(self.outputs["olean"],alias)
        with alias.open("r+b") as file:held=mmap.mmap(file.fileno(),0,access=mmap.ACCESS_WRITE)
        try:
            with self.scope() as scope:
                self.assertEqual(self.read(),self.expected)
                self.assertEqual((scope.stats["certified"],scope.stats["declined"]),(0,1))
                self.assertEqual(self.read(),self.validate())
        finally:held.close()

    def test_tool_resolver_and_result_corruption_latch(self):
        with self.scope() as scope:
            self.read()
            with patch.dict(os.environ,{"ELAN_HOME":str(self.root/"changed")}):
                with self.assertRaises((ValueError,OSError)):self.read()
            with self.assertRaisesRegex(ValueError,"OWNER_LOST"):scope.verify_for_commit()
        with self.scope() as scope:
            self.read()
            entry=next(iter(scope.entries.values()))
            entry.result=b"{}"
            with self.assertRaisesRegex(ValueError,"RESULT_CHANGED"):scope.verify_for_commit()

    def test_scope_source_replacement_and_owner_loss(self):
        with self.scope() as scope:
            self.read()
            with patch.dict(sys.modules,{reader.__name__:None}):
                with self.assertRaisesRegex(ValueError,"LOADED_IMPLEMENTATION"):scope.verify_for_commit()
        with self.scope() as scope:
            self.read()
            with patch.object(scheduling._ACTIVE_LOCAL,"current",None):
                with self.assertRaisesRegex(ValueError,"OWNER_LOST"):self.read()

    def test_plain_calls_and_unowned_context_keep_original(self):
        with reader.held_ordinary_record_scope(self.root) as inactive:
            self.assertFalse(inactive.enabled)
            self.assertIs(reader.selected(self.root,leaf.validate_recorded),leaf.validate_recorded)
            self.assertEqual(inactive.verify_for_commit()["calls"],0)
        with scheduling.heavy_verification(self.root,self.conn,operation="PAID_SCAN") as check:
            with reader.held_ordinary_record_scope(self.root,check_budget=check) as no_publication:
                self.assertFalse(no_publication.enabled)
                self.assertEqual(self.read(),self.expected)
