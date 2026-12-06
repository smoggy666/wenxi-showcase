# 学习证据与作答工作流

以下为现有源码连续选段，保留原缩进。

## 提交后关联核验结果

工作台将提交关联到本轮保存的作答版本，返回该次评估的结果。

```python
        if submit:
            id=str(uuid4());db.execute('INSERT INTO submissions(id,attempt_id,revision_id,idempotency_key,payload) VALUES(?,?,?,?,?)',(id,attempt_id,revision,body.idempotency_key,payload))
            assessment=assess(db,id,course_id,attempt_id)
            return {'id':id,'revision':number+1,'evaluation':assessment['evaluation'],'assessment':assessment}
        return {'id':revision,'revision':number+1}
```

## 受助影响本轮新证据

作答评估保留已有历史，本轮的能力切片标记为无新增独立证据。

```python
        # Whole-question exclusion. Never manufacture pre-help evidence from an
        # unverified draft. Existing immutable assessments/evidence stay intact.
        for item in result['slices'].values():
            item['independent']=False
            item['uncertainty']='本题已有解题帮助或帮助性质无法确认；本次不新增独立证据。'
```

## 知识地图结果标签

地图区分最终答案与帮助状态。判定独立证据由业务层完成。

```js
// Shared display semantics: answer verdict and assistance are not evidence grants.
function knowledgeSubmissionLabel(entry,editing=false){
 if(!entry)return editing?'草稿':'待提交';
 const evaluation=entry.evaluation||'待核实';
 let label=evaluation==='正确'||evaluation==='错误'?'最终答案'+evaluation:evaluation;
 if(evaluation==='正确'&&(entry.help||[]).some(h=>h.status==='complete'&&h.response))label+=' · 本轮接受帮助';
 return label;
}
```
