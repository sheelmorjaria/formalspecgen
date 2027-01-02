// Copyright 2027 Sheel Morjaria
// SPDX-License-Identifier: Apache-2.0
'use strict';
function main(){
 const fs=require('node:fs');
 if(process.version!=='v24.21.0')throw Error('Unsupported pinned Node runtime');
 const operation=process.argv[2];
 if(!['project','replay'].includes(operation))throw Error('Unsupported projection operation');
 const {Scope19}=require('/input/pari.cjs');
 const value=JSON.parse(fs.readFileSync('/input/data.json','utf8'));
 let audit;
 if(operation==='project')audit=Scope19.run(value);
 else {
  if(!Scope19.verify(value))throw Error('Scope19 replay mismatch');
  audit=value;
 }
 if(!Scope19.verify(audit))throw Error('Scope19 self-check failed');
 process.stdout.write(JSON.stringify(audit));
}
try{main()}catch{
 // Do not publish source excerpts from the separately supplied engine in a stack trace.
 process.stderr.write('Scope19 evaluation or replay rejected.');process.exitCode=1;
}
