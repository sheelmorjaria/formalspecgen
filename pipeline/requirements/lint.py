"""Explicit textual heuristics; not contradiction solving or specification adequacy."""
import re
import unicodedata


def lint(catalogue):
    findings=[];terms={};texts={}
    for term in catalogue.glossary:
        for value in (term.name,*term.aliases):
            key=unicodedata.normalize('NFKC',value).strip().casefold()
            if key in terms:
                findings.append({'code':'GLOSSARY_ALIAS_COLLISION','ids':[terms[key],term.id],'term':value,'basis':'EXACT_NORMALIZED_MATCH'})
            terms[key]=term.id
    for requirement in catalogue.requirements:
        for word in re.findall(r'\b(?:fast|soon|appropriate|user-friendly|etc)\b',requirement.text,re.I):
            findings.append({'code':'AMBIGUOUS_WORD','ids':[requirement.id],'word':word,'basis':'LINGUISTIC_HEURISTIC'})
        key=' '.join(requirement.text.casefold().split())
        if key in texts:findings.append({'code':'POSSIBLE_DUPLICATE_REQUIREMENT','ids':[texts[key],requirement.id],'basis':'EXACT_NORMALIZED_MATCH'})
        texts[key]=requirement.id
        if not requirement.acceptance:findings.append({'code':'MISSING_ACCEPTANCE_CRITERIA','ids':[requirement.id],'basis':'DECLARED_FIELD_ABSENT'})
    if not catalogue.use_cases:findings.append({'code':'NO_USE_CASES','ids':[],'basis':'DECLARED_FIELD_ABSENT'})
    return findings
