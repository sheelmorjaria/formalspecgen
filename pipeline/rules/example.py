"""Declared inventory rules; equality belongs to the successful row."""
from .models import Table


def example(catalogue_sha256=None):
    def p(field,op,value=None,other=None):return {'field':field,'operator':op,**({'other_field':other} if other else {'value':value})}
    rows=[('AUTH',[p('authenticated','eq',False)],'auth',['REQ-AUTH']),
          ('QUANTITY',[p('authenticated','eq',True),p('quantity','le',0)],'quantity',['REQ-QUANTITY']),
          ('STOCK',[p('authenticated','eq',True),p('quantity','gt',0),p('quantity','gt',other='stock')],'stock',['REQ-STOCK']),
          ('RESERVE',[p('authenticated','eq',True),p('quantity','gt',0),p('quantity','le',other='stock')],'reserve',['REQ-STOCK','REQ-QUANTITY'])]
    return Table.model_validate({'id':'RULESET-INVENTORY','title':'Reserve inventory','catalogue_sha256':catalogue_sha256,
      'variables':[{'name':'authenticated','kind':'bool'},{'name':'quantity','kind':'int','minimum':-1,'maximum':3},{'name':'stock','kind':'int','minimum':0,'maximum':3}],
      'actions':[{'id':'ACTION-'+k,'label':v} for k,v in [('auth','Reject authentication'),('quantity','Reject nonpositive quantity'),('stock','Reject insufficient stock'),('reserve','Reserve stock')]]+[{'id':'ACTION-preserve','label':'Preserve stock','kind':'obligation'}],
      'rules':[{'id':'RULE-'+name,'conditions':conditions,'actions':['ACTION-'+outcome]+([] if outcome=='reserve' else ['ACTION-preserve']), 'requirements':refs if catalogue_sha256 else []} for name,conditions,outcome,refs in rows]})
