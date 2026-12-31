"""Exhaustive analysis of declared finite domains, never a program proof."""
import itertools
import operator
from pipeline.generation_workflows import encoded,sha256

OPS={'eq':operator.eq,'ne':operator.ne,'lt':operator.lt,'le':operator.le,'gt':operator.gt,'ge':operator.ge}


def predicate(p,values):return OPS[p.operator](values[p.field],values[p.other_field] if p.other_field else p.value)


def analyse(table,max_cases=4096,max_evaluations=8000000,max_tests=256):
    size=1
    for v in table.variables:size*=len(v.values())
    if size>max_cases:raise ValueError('finite input grid exceeds max_cases; no partial analysis')
    # Admission charges every potential comparison, including inadmissible inputs.
    work=size*(len(table.admissibility)+sum(len(r.conditions) for r in table.rules)+len(table.rules))
    if work>max_evaluations:raise ValueError('comparison work exceeds max_evaluations; no partial analysis')
    counts={'admissible':0,'uncovered':0,'overlapping':0,'conflicting':0}
    witnesses={k:[] for k in ('uncovered','overlapping','conflicting')};reachable=set();essential=set();tests={}
    row_representatives={};boundary_representatives={}
    def select(values,hits,reason):
        key=sha256(encoded(values))
        if key not in tests:
            if len(tests)>=max_tests:raise ValueError('test plan exceeds max_tests; no partial plan')
            unique=len(hits)==1
            tests[key]={'id':'TEST-'+key[:16],'inputs':values,'matched_rules':[r.id for r in hits],
              'oracle_status':'DECLARED' if unique else 'UNSPECIFIED' if not hits else 'AMBIGUOUS',
              'expected_actions':list(hits[0].actions) if unique else None,
              'requirements':sorted({x for r in hits for x in r.requirements}),'reasons':[], 'execution':'NOT_EXECUTED','claim':'NO_PROOF'}
        tests[key]['reasons'].append(reason)
    boundaries={v.name:set() for v in table.variables}
    for v in table.variables:
        if v.kind=='bool':boundaries[v.name].update((False,True))
        else:boundaries[v.name].update(x for x in (v.minimum,v.maximum,-1,0,1) if v.minimum<=x<=v.maximum)
    predicates=(*table.admissibility,*(p for r in table.rules for p in r.conditions))
    for p in predicates:
        if p.other_field is None:
            var=next(v for v in table.variables if v.name==p.field)
            if var.kind=='int':boundaries[p.field].update(x for x in (p.value-1,p.value,p.value+1) if var.minimum<=x<=var.maximum)
    for values_tuple in itertools.product(*(v.values() for v in table.variables)):
        values=dict(zip((v.name for v in table.variables),values_tuple))
        if not all(predicate(p,values) for p in table.admissibility):continue
        counts['admissible']+=1;hits=[]
        for row in table.rules:
            results=[predicate(p,values) for p in row.conditions];failed=[i for i,ok in enumerate(results) if not ok]
            if not failed:
                hits.append(row);reachable.add(row.id)
            elif len(failed)==1:essential.add((row.id,failed[0]))
        categories=[]
        if not hits:categories.append('uncovered')
        if len(hits)>1:
            categories.append('overlapping')
            if len({tuple(sorted(r.actions)) for r in hits})>1:categories.append('conflicting')
        for category in categories:
            counts[category]+=1
            if len(witnesses[category])<32:witnesses[category].append({'inputs':values,'rules':[r.id for r in hits]})
            if counts[category]==1:select(values,hits,category)
        for row in hits:
            if row.id not in row_representatives:
                row_representatives[row.id]=values;select(values,hits,'row:'+row.id)
        for field,points in boundaries.items():
            if values[field] in points and (field,values[field]) not in boundary_representatives:
                boundary_representatives[field,values[field]]=values;select(values,hits,'boundary:'+field+'='+str(values[field]))
        for p in predicates:
            if p.other_field and values[p.field]==values[p.other_field]:
                key=('equality',p.field,p.other_field)
                if key not in boundary_representatives:
                    boundary_representatives[key]=values;select(values,hits,'equality:'+p.field+'='+p.other_field)
    return {'analysis_complete':True,'scope':'DECLARED_FINITE_DOMAIN','grid_size':size,'comparison_budget_charged':work,
      'counts':counts,'witnesses':witnesses,'witness_limit_per_category':32,
      'unreachable_rules':[r.id for r in table.rules if r.id not in reachable],
      'redundant_conditions':[{'rule':r.id,'condition_index':i} for r in table.rules for i in range(len(r.conditions)) if (r.id,i) not in essential],
      'tests':list(tests.values()),'claim':'NO_PROOF','tests_executed':False,
      'limitations':['Completeness is only over the declared finite domain and admissibility predicates.',
        'Conflicts compare symbolic action sets, not implemented effects. No invariant preservation is established.',
        'Expected actions are caller declarations; gaps and multiple matches have no test oracle.']}
