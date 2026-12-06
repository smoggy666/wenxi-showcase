"""Bounded, whole-clause TCP verifier. Unknown prose never grants evidence."""
import re

VERSION = 'tcp-bounded-1'


def clauses(text):
    return [s.strip().replace(' ', '') for s in re.split(r'[，,、。；;\n]+', text) if s.strip()]


def evaluate(question, answer, reason):
    result = {'method': VERSION, 'question': question, 'answer': answer, 'reason': reason,
              'evaluation': '待核实', 'uncertainty': '', 'slices': {}}
    def unknown(why):
        result['uncertainty'] = why
        return result
    if any(re.search(r'\d{11,}',text) for text in (question,answer,reason)):
        return unknown('数字超过 TCP 32 位序号可核验范围；未执行转换。')
    if re.search(r'SYN|FIN|回绕|溢出', question, re.I):
        return unknown('含未支持的控制位或序号回绕条件。')
    # A direct structure question tests a fact that the source has not supplied.
    structure_question=re.fullmatch(r'(?:TCP\s*)?数据长度是否(?:包含|包括)(?:TCP\s*)?首部[?？。]?', question.strip(), re.I)
    if structure_question:
        result['question_fingerprint']={'type':'structure','topic':'data_length_header'}
        statements=clauses(answer+'\n'+reason)
        good=r'(?:TCP)?数据长度(?:不含|不包含|不包括)(?:TCP)?首部'
        bad=r'(?:TCP)?数据长度(?:包含|包括|含)(?:TCP)?首部'
        if not statements or not all(re.fullmatch(good+'|'+bad,c,re.I) for c in statements):
            return unknown('首部区分作答包含未解析或冲突的文字。')
        values=[bool(re.fullmatch(good,c,re.I)) for c in statements]
        if len(set(values))!=1:return unknown('首部区分解释自相矛盾。')
        correct=values[0]; result['evaluation']='正确' if correct else '错误'
        result['slices']['K3']={'result':result['evaluation'],'independent':correct,
            'reliable_difficulty':not correct,'basis':answer+'\n'+reason,'uncertainty':''}
        return result
    # All relevant parameters must come from the frozen teacher question.
    question_normal=question.replace('完整、按序','完整按序')
    natural_ordered=re.fullmatch(r'主机\s*([A-Za-z])\s*向主机\s*([A-Za-z])\s*发送一个\s*TCP\s*数据段[，,]首个数据字节的序列号为\s*(\d+)[，,]数据部分长度为\s*(\d+)\s*字节[。.]假设数据被完整按序接收[，,]且此前的数据均已收到[。.]请计算主机\s*([A-Za-z])\s*返回的\s*ACK\s*确认号[，,]并解释原因[。.]?',question_normal)
    if natural_ordered and natural_ordered[2]==natural_ordered[5]:
        question_normal=f'首字节序号为{natural_ordered[3]}，数据长度为{natural_ordered[4]}字节，完整按序接收，此前数据均已收到，ACK？'
    natural_gap=re.fullmatch(r'(?:TCP[，,：:]?)?已连续收到\s*(\d+)\s*[-–—~至到]\s*(\d+)[，,]另收到\s*(\d+)\s*[-–—~至到]\s*(\d+)[，,]但\s*(\d+)\s*[-–—~至到]\s*(\d+)未到[，,]此前字节已连续接收[，,。；;]?(?:求|问|请问)?(?:ACK|确认号)(?:是|为)?(?:多少)?[?？]?', question_normal.replace(' ',''), re.I)
    if natural_gap:
        a,b,c,d,g,h=map(int,natural_gap.groups())
        question_normal=f'首字节序号为{a}，数据长度为{d-a+1}字节，已连续收到{a}–{b}，缺失{g}–{h}，乱序收到{c}–{d}，此前字节已连续接收，ACK？'
    question=question_normal
    starts = re.findall(r'首(?:个)?(?:数据)?字节(?:的)?(?:序列号|序号)?\s*(?:为|是|[:：=])?\s*(\d+)', question_normal)
    lengths = re.findall(r'(?:数据(?:部分)?(?:的)?长度|长度)\s*(?:为|是|[:：=])?\s*(\d+)\s*字节', question)
    if len(starts) != 1 or len(lengths) != 1:
        return unknown('原题首字节或数据长度缺失、多义，或不在支持语法内。')
    s, n = int(starts[0]), int(lengths[0]); end = s+n-1
    if n < 1 or s+n >= 2**32:
        return unknown('长度或序号超出支持范围。')
    prefix = re.search(r'(?:之前|此前)(?:的)?(?:数据|字节)(?:均|都|已|连续|全部)*(?:已收到|收到|接收)', question)
    ordered = re.search(r'(?:完整按序|完整且按序|全部按序|按序完整)(?:接收|收到)', question)
    gaps = list(re.finditer(r'缺失\s*(\d+)\s*[-–—~至到]\s*(\d+)', question))
    outs = list(re.finditer(r'乱序(?:收到|接收)\s*(\d+)\s*[-–—~至到]\s*(\d+)', question))
    continuous_ranges = list(re.finditer(r'连续(?:收到|接收)\s*(\d+)\s*[-–—~至到]\s*(\d+)',question))
    if gaps or outs:
        if len(gaps)!=1 or len(outs)!=1 or len(continuous_ranges)!=1 or ordered:
            return unknown('仅支持唯一缺口、唯一乱序尾部和唯一连续前缀；不能同时声明完整按序。')
    elif continuous_ranges:
        return unknown('正常按序题含额外连续范围，条件待核实。')
    gap=gaps[0] if gaps else None
    out=outs[0] if outs else None
    header = re.search(r'(?:不含|不包括|不包含)\s*(?:TCP\s*)?首部', question, re.I)
    # Consume the entire source: finding valid words inside a negation is unsafe.
    qpatterns=[r'(?:一个|某个|某|一)?TCP(?:报文段|数据段|段)?',
        r'(?:一个|某个|某|一)?TCP(?:报文段|数据段|段)?(?:的)?首(?:个)?(?:数据)?字节(?:的)?(?:序列号|序号)?(?:为|是|[:：=])?\d+',
        r'首(?:个)?(?:数据)?字节(?:的)?(?:序列号|序号)?(?:为|是|[:：=])?\d+',
        r'(?:数据(?:部分)?(?:的)?长度|长度)(?:为|是|[:：=])?\d+字节(?:[（(](?:不含|不包括|不包含)(?:TCP)?首部[）)])?',
        r'(?:完整按序|完整且按序|全部按序|按序完整)(?:接收|收到)(?:且(?:之前|此前)(?:的)?(?:数据|字节)(?:均|都|已|连续|全部)*(?:已收到|收到|接收))?',
        r'(?:之前|此前)(?:的)?(?:数据|字节)(?:均|都|已|连续|全部)*(?:已收到|收到|接收)',
        r'(?:数据长度)?(?:不含|不包括|不包含)(?:TCP)?首部',
        r'缺失\d+[-–—~至到]\d+',r'乱序(?:收到|接收)\d+[-–—~至到]\d+',
        r'(?:已)?连续(?:收到|接收)\d+[-–—~至到]\d+',
        r'(?:求|问|请问|计算|正确的)?(?:ACK|确认号)(?:是|为|应为)?(?:多少|什么|\?|？)*(?:[?？])?',
    ]
    for clause in clauses(question_normal):
        if not any(re.fullmatch(p,clause,re.I) for p in qpatterns):
            return unknown('原题存在未支持或可能冲突的条件：'+clause)
    if gap:
        continuous=continuous_ranges[0]
        if not continuous or tuple(map(int,continuous.groups())) != (s,int(gap[1])-1):
            return unknown('缺失题需明确本段连续收到的前缀范围。')
    if not prefix or not (ordered or (gap and out)):
        return unknown('需明确此前数据连续收到及完整按序接收，或明确缺口与乱序区间。')
    ack = s+n; key = 'K2'
    if gap:
        if not out: return unknown('缺口缺少乱序区间。')
        g,h = map(int,gap.groups()); o,p = map(int,out.groups())
        if not (s < g <= h < o <= p == end and o == h+1):
            return unknown('缺口、连续前缀与乱序范围矛盾或不完整。')
        ack=g; key='K4'
    elif re.search(r'缺失|丢失|乱序', question):
        return unknown('缺失或乱序条件无法可靠解析。')
    result['parameters']={'start':s,'length':n,'end':end,'expected_ack':ack}
    result['question_fingerprint']={'type':'gap' if gap else 'ordered',
        'start':s,'length':n,'previous_contiguous':True,'header_excluded_disclosed':bool(header),
        'gap':list(map(int,gap.groups())) if gap else None,
        'out_of_order':list(map(int,out.groups())) if out else None,
        'continuous':list(map(int,continuous_ranges[0].groups())) if gap else None}
    facts={}; leftover=[]
    patterns=[
        ('ack',r'(?:ACK|确认号)(?:为|是|=|：|:)?(\d+)'),
        ('ack',r'(\d+)'),
        ('range',r'(?:数据(?:字节)?(?:序号)?范围|字节范围|序号范围)(?:为|是|=|：|:)?(\d+)[-–—~至到](\d+)(?:字节)?'),
        ('next',r'(?:ACK表示)?下一个(?:期望|期待)?(?:收到的|接收的)?字节(?:序号)?(?:为|是|=|：|:)?(\d+)'),
        ('missing',r'(?:ACK表示)?首个缺失字节(?:序号)?(?:为|是|=|：|:)?(\d+)'),
        ('header',r'数据长度(?:不含|不包括|不包含)(?:TCP)?首部'),
        ('header_wrong',r'数据长度(?:包含|包括|含)(?:TCP)?首部'),
    ]
    reason_normal=reason
    natural_reason=re.fullmatch(r'本段数据的字节序号为\s*(\d+)\s*[-–—~～至到]\s*(\d+)[，,]共\s*(\d+)\s*字节[。.]确认号表示接收方下一个期望收到的字节序号[，,]因此为\s*(\d+)[。.]?',reason.strip())
    if natural_reason:
        a,b,length,next_byte=map(int,natural_reason.groups())
        if b-a+1 != length or length != n:
            return unknown('解释中的字节范围与声明长度矛盾。')
        reason_normal=f'数据范围{a}–{b}，下一个期望字节{next_byte}'
    for c in clauses(answer+'\n'+reason_normal):
        for kind,pat in patterns:
            m=re.fullmatch(pat,c,re.I)
            if m:
                facts.setdefault(kind,[]).append(tuple(map(int,m.groups())) if m.groups() else ())
                break
        else: leftover.append(c)
    if leftover:
        return unknown('存在未解析或可能冲突的作答文字：'+'；'.join(leftover))
    if 'ack' not in facts: return unknown('尚未识别明确的确认号答案。')
    correct=all(v==(ack,) for v in facts['ack'])
    result['evaluation']='正确' if correct else '错误'
    def add(k,valid,full):
        result['slices'][k]={'result':'正确' if valid else '错误', 'independent':bool(valid and full),
                             'reliable_difficulty':bool(not valid and full),
                             'basis':answer+'\n'+reason, 'uncertainty':'' if full else '解释证据不足；数值命中不代表独立能力。'}
    if 'range' in facts:
        good=all(v==(s,end) for v in facts['range']);add('K1',good,True)
    semantic='missing' if gap else 'next'
    full=semantic in facts and all(v==(ack,) for v in facts[semantic])
    add(key,correct and (semantic not in facts or full),full)
    result['slices'][key]['reliable_difficulty']=bool(semantic in facts and not full)
    ack_facts=[v[0] for kind in ('ack','next','missing') for v in facts.get(kind,[])]
    if len(set(ack_facts))>1:
        result['slices'][key].update(result='待核实',independent=False,reliable_difficulty=False,uncertainty='确认号、下一期望字节与首个缺失字节的陈述冲突。')
        result['evaluation']='待核实'
    if 'K1' in result['slices'] and result['slices']['K1']['result']=='错误':
        result['slices'][key]['independent']=False
        result['slices'][key]['uncertainty']='范围与后续推理冲突，尚不足以证明独立能力。'
    if 'header' in facts:
        add('K3',True,not bool(header))
        if header:result['slices']['K3']['uncertainty']='原题已直接给出首部区分结论，复述不构成独立证据。'
    if 'header_wrong' in facts: add('K3',False,True)
    if 'header' in facts and 'header_wrong' in facts:
        result['slices']['K3'].update(result='待核实',independent=False,reliable_difficulty=False,uncertainty='首部区分陈述自相矛盾。')
        result['evaluation']='待核实'
    if any(v['result']=='错误' for v in result['slices'].values()):result['evaluation']='错误'
    return result
