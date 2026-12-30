"""Output-only extra commands require an exact reviewed model and draft revision."""
from unittest import TestCase
from nc.model_command_policy import ModelKey,VerifiedModel
from nc.model_command_metrics import assess_model_command
from nc.model_command_review import ModelCommandReview
from nc.model_command_overrides import ModelCommandOverrides


class ModelExtraCommands(TestCase):
    def test_exact_compiled_extra_read_and_response_are_info_only(self):
        from nc.model_command_policy import checked_model_command,extra_command_item
        key=ModelKey("BB","comware","5940")
        item=extra_command_item("a"*32,1,"once")
        self.assertEqual(checked_model_command(key,item,"display clock"),"display clock")
        for bad in ("display current-configuration","display clock | include 12","display clock; reload","show clock"):
            with self.assertRaises(ValueError):checked_model_command(key,item,bad)
        with self.assertRaises(ValueError):checked_model_command(ModelKey("WLC","aos8","7240XM"),item,"display clock")
        metric=assess_model_command(key,item,"display clock","2026-12-23 12:01:00",{},complete=True,transport_status="success")
        self.assertTrue(metric.parsed)
        self.assertEqual((metric.level,metric.value),("info",None))
        for raw in ("","permission denied","--More--","Invalid input","Unknown command"):
            self.assertFalse(assess_model_command(key,item,"display clock",raw,{},complete=True,transport_status="success").parsed)

    def test_exact_reviewed_override_survives_reload_and_supersedes_only_same_draft(self):
        from nc.model_command_policy import extra_command_item
        key=ModelKey("BB","comware","5940")
        a=VerifiedModel("a","a"*32,key,"7.1")
        b=VerifiedModel("b","b"*32,key,"7.1")
        c=VerifiedModel("c","c"*32,key,"7.1")
        overrides=ModelCommandOverrides()
        def apply(book,item,command,peers):
            receipt=ModelCommandReview()
            args=dict(owner="fixture",config_revision=1,account_revision=1)
            token=receipt.begin(a,peers,item,command,**args)
            self.assertEqual(receipt.start_trial(token,a,peers,item,command,**args),command)
            self.assertTrue(receipt.complete(token,a,peers,item,command,parsed=True,**args))
            return book.apply(receipt,token,a,peers,item,command,**args)
        first=extra_command_item("a"*32,1,"once")
        separate=extra_command_item("b"*32,1,"required")
        second=extra_command_item("a"*32,2,"unused")
        overrides=apply(overrides,first,"display clock",(a,b))
        overrides=apply(overrides,separate,"display lldp neighbor-information",(a,b))
        overrides=apply(overrides,second,"display clock",(a,b))
        loaded=ModelCommandOverrides.from_private_record(overrides.private_record())
        self.assertEqual(set(loaded.extra_commands_for(a)),{(separate,"display lldp neighbor-information"),(second,"display clock")})
        self.assertEqual(loaded.extra_commands_for(c),())
        self.assertIsNone(loaded.command_for(a,first))
