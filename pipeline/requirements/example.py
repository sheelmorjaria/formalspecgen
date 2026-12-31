"""A manually declared example, not a generated or reviewed specification."""
from .models import Catalogue

BRIEF=('Customers reserve available stock. Quantities must be positive. Insufficient stock is rejected. '
       'Cancelling an active reservation restores its stock exactly once. Requests require authentication.')


def example():
    requirement_texts=[('REQ-STOCK','Reject reservations exceeding available stock.'),
        ('REQ-QUANTITY','Require positive reservation quantities.'),
        ('REQ-CANCEL','Restore stock exactly once when cancelling an active reservation.'),
        ('REQ-AUTH','Require an authenticated customer.')]
    ref={'document_id':'DOC-BRIEF','start':0,'end':len(BRIEF),'quote':BRIEF}
    return Catalogue.model_validate({'title':'Inventory reservations','documents':[{'id':'DOC-BRIEF','title':'Inventory brief','text':BRIEF}],
        'requirements':[{'id':rid,'text':text,'acceptance':[text],'source_refs':[ref]} for rid,text in requirement_texts],
        'glossary':[{'id':'TERM-RESERVATION','name':'reservation','definition':'A separately identified allocation of stock.','aliases':['stock allocation']}],
        'actors':[{'id':'ACT-CUSTOMER','name':'Customer','requirements':['REQ-AUTH']},{'id':'ACT-INVENTORY','name':'Inventory service'}],
        'use_cases':[{'id':'UC-RESERVE','name':'Reserve stock','primary_actor':'ACT-CUSTOMER',
            'requirements':['REQ-STOCK','REQ-QUANTITY','REQ-AUTH'],'preconditions':['Customer is authenticated.'],
            'main_flow':[{'id':'STEP-REQUEST','actor':'ACT-CUSTOMER','target_actor':'ACT-INVENTORY','action':'Request a reservation','requirements':['REQ-AUTH']},
                         {'id':'STEP-CHECK','actor':'ACT-INVENTORY','action':'Check quantity and available stock','requirements':['REQ-STOCK','REQ-QUANTITY']},
                         {'id':'STEP-RESERVE','actor':'ACT-INVENTORY','action':'Record reservation and reduce available stock','requirements':['REQ-STOCK']}],
            'alternatives':[{'id':'ALT-STOCK','after_step':'STEP-CHECK','condition':'Requested quantity exceeds available stock.',
                'steps':[{'id':'STEP-REJECT','actor':'ACT-INVENTORY','target_actor':'ACT-CUSTOMER','action':'Reject the reservation','requirements':['REQ-STOCK']}],
                'outcome':'Reservation rejected.','preserves':['available stock']}],
            'postconditions':['A separately identified reservation exists.']},
            {'id':'UC-CANCEL','name':'Cancel reservation','primary_actor':'ACT-CUSTOMER','requirements':['REQ-CANCEL'],
             'preconditions':['Reservation exists and is active.'],
             'main_flow':[{'id':'STEP-CANCEL','actor':'ACT-CUSTOMER','target_actor':'ACT-INVENTORY','action':'Request cancellation','requirements':['REQ-CANCEL']},
                          {'id':'STEP-RESTORE','actor':'ACT-INVENTORY','action':'Restore stock and mark the reservation cancelled atomically','requirements':['REQ-CANCEL']}],
             'alternatives':[{'id':'ALT-CANCELLED','after_step':'STEP-CANCEL','condition':'Reservation is already cancelled.',
                 'outcome':'Reject repeated cancellation.','preserves':['available stock']}],
             'postconditions':['Stock is restored once; reservation is cancelled.']}],
        'assumptions':['Reservation identity, concurrency and transaction isolation require separate implementation validation.']})
