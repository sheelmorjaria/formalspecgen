import {renderToString} from '/uml/plantuml.js';
const $=id=>document.getElementById(id), token=location.hash.slice(1);
$('database').href='/database#'+token;
let result, source, view, svg, useCase;
async function call(action,args={}) {
  const response=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-Studio':token},body:JSON.stringify({action,...args})});
  const data=await response.json();
  if(!response.ok) throw Error(data.error||'Open the complete session URL printed by Design Studio.');
  return data.result;
}
function failure(error){$('error').hidden=false;$('error').textContent=error.message;}
function clear(){result=svg=null;$('plantuml').textContent='';$('diagram').replaceChildren();$('element').replaceChildren();$('details').textContent='Generate a view to inspect its model references.';for(const id of ['element','trace','svg','json'])$(id).disabled=true;}
async function inspect(){
  if(!result)return;
  const detail=await call('diagram_trace',{source_text:source,view,use_case:useCase,element:$('element').value});
  const links=result.requirement_associations.filter(a=>a.element_ids.includes($('element').value));
  $('details').textContent=JSON.stringify({claim:'NO_PROOF',review:'NOT_AUTHENTICATED',...detail,requirement_associations:links},null,2);
}
async function generate(){
  clear();$('error').hidden=true;$('status').textContent='Generating and rendering local preview…';$('generate').disabled=true;
  try {
    source=$('source').value;view=$('view').value;useCase=['activity','sequence'].includes(view)?$('use-case').value:null;
    const prepared=await call('diagram_preview',{source_text:source,view,use_case:useCase});
    $('plantuml').textContent=prepared.plantuml;
    const raw=await new Promise((resolve,reject)=>renderToString(prepared.plantuml.trim().split('\n'),resolve,e=>reject(Error(String(e)))));
    const renderedText=new DOMParser().parseFromString(raw,'image/svg+xml').documentElement.textContent;
    if(!prepared.diagram.nodes.every(n=>view==='activity'?renderedText.includes(n.label):raw.includes(n.id)))throw Error('The local renderer did not return the expected model elements.');
    svg=await call('diagram_svg',{content:raw});
    const document=new DOMParser().parseFromString(svg,'image/svg+xml');
    $('diagram').replaceChildren(document.documentElement);
    result=prepared;
    const elements=[...result.diagram.nodes,...result.diagram.edges,...result.diagram.nodes.flatMap(n=>n.attributes)];
    for(const element of elements){const option=new Option(element.label+' · '+element.id.slice(0,14),element.id);$('element').add(option);}
    for(const id of ['element','trace','svg','json'])$(id).disabled=false;
    $('status').textContent=`${result.diagram.nodes.length} nodes · ${result.diagram.edges.length} relationships · Preview only · Input SHA-256 ${result.diagram.input_sha256}`;
    await inspect();
  } finally {$('generate').disabled=false;}
}
function save(name,value,type){const url=URL.createObjectURL(new Blob([value],{type}));const link=document.createElement('a');link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function on(id,event,handler){$(id).addEventListener(event,()=>Promise.resolve().then(handler).catch(failure));}
on('generate','click',generate);
on('example','click',async()=>{$('source').value=await call('diagram_example',{view:$('view').value});await generate();});
on('view','change',()=>{clear();$('status').textContent='Select a compatible model or load the example for this view.';});
on('use-case','input',()=>{clear();$('status').textContent='Use case changed; generate a fresh preview.';});
on('source','input',()=>{clear();$('status').textContent='Input changed; generate a fresh preview.';});
on('file','change',async()=>{const f=$('file').files[0];if(!f)return;if(f.size>2000000)throw Error('Input exceeds 2 MB.');$('source').value=await f.text();await generate();});
on('trace','click',inspect);on('element','change',inspect);
$('diagram').addEventListener('click',event=>{
  let target=event.target;
  while(target&&target!==$('diagram')){
    const text=[target.getAttribute?.('id'),target.getAttribute?.('data-entity')].join(' ');
    const match=text.match(/n_[a-f0-9]{64}/);
    if(match&&result?.diagram.nodes.some(n=>n.id===match[0])){$('element').value=match[0];inspect().catch(failure);return;}
    target=target.parentElement;
  }
});
on('svg','click',()=>save(view+'.svg',svg,'image/svg+xml'));
on('json','click',()=>save('design-preview.json',JSON.stringify({schema:'formalspecgen-design-preview-v1',source_text:source,...result},null,2),'application/json'));
(async()=>{$('source').value=await call('diagram_example',{view:'class'});await generate();})().catch(failure);
