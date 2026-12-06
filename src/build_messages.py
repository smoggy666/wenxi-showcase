"""Frozen approved assembly: only case.input; full JSON Schema inline."""
import json
from pathlib import Path


def build_messages(case, frozen):
    module=case['module']
    prompt=(Path(frozen)/'prompts'/(module+'.md')).read_text(encoding='utf8').strip()
    if module in ('B-01','T5'):
        schema=json.loads((Path(frozen)/'protocols'/(module+'.output.schema.json')).read_bytes())
        prompt+='\n\n完整输出JSON Schema如下，字段和约束均为本次任务要求。\n'+json.dumps(schema,ensure_ascii=False)
    return [{'role':'system','content':prompt},
            {'role':'user','content':json.dumps(case['input'],ensure_ascii=False)}]
