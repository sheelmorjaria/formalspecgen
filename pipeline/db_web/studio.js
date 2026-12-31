import { renderToString } from "/uml/plantuml.js";

const $ = sel => document.querySelector(sel);
const token = location.hash.slice(1);
const steps = [
  ["Problem input", "Describe your application", "Start with the sample, open a project or draft a design with your configured model."],
  ["Domain classes", "Edit the domain model", "Edit class attributes and dependencies in PlantUML. Apply changes to rebuild the diagram."],
  ["ER diagram", "Define keys and relationships", "Review the physical tables, required attributes and relationships. Edit the model to change any key."],
  ["Initial schema", "Inspect the initial schema", "PostgreSQL DDL generated from the initial ER diagram. Referenced tables are created first."],
  ["Normalization", "Review the normal forms", "Follow each decomposition based on the keys and functional dependencies you supplied."],
  ["SQL playground", "Explore your database", "Queries run in PostgreSQL in your browser. Reset to reload the model and sample rows."],
  ["Report & export", "Export your design", "Take your diagrams, design decisions and PostgreSQL scripts with you."]
];
let project, provider, step = 0, form = 0, tab = 0, dataRows, notes, busy = false;
let worker, timer, messageTimer, sql = "", report, editCallback;
const esc = v => String(v).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const btn = (action,text,cls="") => `<button class="${cls}" data-act="${action}">${esc(text)}</button>`;
const ai = (action,text) => provider ? btn(action,text) : "";
const list = (items,cls="") => `<ol class="${cls}">${items.map(x=>`<li>${esc(x)}</li>`).join("")}</ol>`;
const final = () => report.stages.at(-1);
const json = obj => JSON.stringify(obj,null,2);

function notify(text, ms=2700) {
  const box = $("#status");
  clearTimeout(messageTimer);
  box.hidden = !text;
  box.textContent = text;
  if(ms) messageTimer = setTimeout(()=>box.hidden=true,ms);
}
function error(message) {
  const box = $("#alert");
  box.hidden = false;
  box.textContent = message;
  box.scrollIntoView({block:"nearest"});
}
async function call(action, params={}) {
  const r = await fetch("/api",{method:"POST",headers:{"Content-Type":"application/json","X-Studio":token},
                                body:JSON.stringify({action,...params})});
  if (r.status === 403) throw Error("Open the complete local URL printed by the studio, including the part after #.");
  const data = await r.json();
  if (!r.ok) throw Error(data.error);
  provider = data.provider;
  return data.result;
}
function resetDB() {
  worker?.terminate();
  worker = null;
  clearTimeout(timer);
}
function replace(data) {
  project = data;
  report = null;
  dataRows = notes = undefined;
  tab = form = 0;
  sql = "";
  resetDB();
}
async function commit() {
  if (step===0 && $("#problem")) {
    const model = {...project.model,title:$("#title").value,problem:$("#problem").value};
    if (model.title!==project.model.title || model.problem!==project.model.problem) {
      const changed = model.problem!==project.model.problem;
      if (changed && !confirm("Keep the current requirements and classes for this edited brief? Review them manually. Cancel to draft with AI instead.")) return false;
      project = await call("design",{model});
      report = null;
      if (changed) notes = undefined;
    }
  }
  if (step===1 && $("#source") && $("#source").value!==project.domain_puml) {
    replace(await call("design",{model:project.model,source:$("#source").value}));
  }
  return true;
}
async function complete() {
  if (!report) report = await call("build",{model:project.model,rows:dataRows,notes});
  return report;
}
function download(filename, value, kind="text/plain") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([value],{type:kind}));
  a.download = filename;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),5000);
}
function dialog(title, body, onApply=null) {
  editCallback = onApply;
  $("#dialog-heading").textContent=title;
  $("#dialog-body").innerHTML=body;
  $("dialog").showModal();
}
function editor(title,value,done) {
  dialog(title,`<p>Changes are validated before replacing the current design.</p>
    <textarea aria-label="Edit JSON" class="code" spellcheck="false" id="model-editor">${esc(json(value))}</textarea>
    <p role="alert" id="editor-error"></p><div class="row end">${btn("apply-editor","Apply changes","primary")}</div>`,done);
}
function diagramCard(title,tools="") {
  return `<div class="card"><div class="row"><h2>${title}</h2>${tools}${btn("zoom","Actual size","flat")}</div>
    <div id="diagram">Rendering locally…</div></div>`;
}
async function svg(source) {
  // Source always comes from the validated serializer, never raw editor input.
  const lines = source.trim().split("\n");
  lines.splice(1,0,"skinparam shadowing false","skinparam roundCorner 9",
    "skinparam classBackgroundColor #FFFFFF","skinparam classBorderColor #397269",
    "skinparam classHeaderBackgroundColor #DBF2E8","skinparam arrowColor #477776",
    "skinparam classFontColor #132E30","skinparam classAttributeFontColor #1B373A",
    "skinparam backgroundColor transparent","skinparam nodesep 38");
  const raw = await new Promise((resolve,reject)=>renderToString(lines,resolve,reject));
  if (!raw.includes("<svg") || /Syntax Error|syntax error/i.test(raw)) throw Error("Diagram failed to render.");
  return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(raw);
}
async function draw(source) {
  const box = $("#diagram");
  const img = new Image();
  img.alt = steps[step][0] + " diagram";
  img.src = await svg(source);
  await img.decode();
  box.replaceChildren(img);
}
function brief() {
  const m=project.model;
  const items = tab===0 ? m.requirements : m.assumptions;
  return `<div class="split"><section class="card">
    <div class="row"><h2>Application brief</h2>${btn("sample","Load example","flat")}</div>
    <label for="title">Project name</label><input id="title" maxlength="100" value="${esc(m.title)}">
    <label for="problem">What should the app do?</label><textarea id="problem" maxlength="8000">${esc(m.problem)}</textarea>
    <p class="muted">${provider ? "Drafting sends this description to "+esc(provider)+" and replaces the design." : "Manual mode · Edit the model directly or open a JSON design. Enable a provider for AI drafting."}</p>
    <div class="row end">${btn("edit","Edit model JSON")}${ai("draft","Draft with AI")}</div>
  </section><section class="card">
    <div class="row"><h2>Design requirements</h2>${btn("review","Edit","flat")}</div>
    <div class="tabs">${["Requirements","Assumptions"].map((v,i)=>btn("tab"+i,v+" · "+(i?m.assumptions:m.requirements).length,tab===i?"active":"")).join("")}</div>
    ${items.length ? list(items,"checks") : "<p>No assumptions recorded.</p>"}
    <p class="muted">Review these statements before continuing. The structured model determines the SQL.</p>
  </section></div>`;
}
function domain() {
  return `<div class="split wide"><div class="card"><div class="row"><h2>PlantUML source</h2>${btn("update","Apply edits")}</div>
    <textarea class="code" id="source" aria-label="Class diagram source" spellcheck="false">${esc(project.domain_puml)}</textarea>
    <p class="muted">Use ? for nullable fields and &lt;&lt;PK1&gt;&gt; for key order. Keep the ' fd comments to preserve dependencies.</p>
    ${btn("help","Syntax guide","flat")}</div>${diagramCard("Class diagram",btn("domain","Save .puml"))}</div>`;
}
function entity() {
  return diagramCard("Entity relationships",btn("edit","Edit keys & tables")+btn("er","Save .puml"))+
    `<div class="card"><h2>Declared dependencies</h2><p class="muted">PK indicates a primary key, FK a foreign key and * a required value.</p>`+
    project.model.tables.map(t=>`<p><strong>${esc(t.name)}</strong> · ${t.fds.map(fd=>esc(fd.left.join(", ")+" → "+fd.right.join(", "))).join(" · ") || "Primary key only"}</p>`).join("")+"</div>";
}
function codeBlock(title,code,action) {
  return `<div class="card"><div class="row"><h2>${title}</h2>${btn(action,"Save SQL")}</div><pre>${esc(code)}</pre></div>`;
}
function changes(stage) {
  return `<ol class="changes">${stage.changes.map((c,i)=>`<li>${esc(c)}${stage.commentary?`<p class="note"><b>Review note</b> · ${esc(stage.commentary[i])}</p>`:""}</li>`).join("")}</ol>`;
}
function normal() {
  const stage=report.stages[form];
  return `<div class="tabs">${report.stages.map((s,i)=>btn("form"+i,`${s.form} · ${s.tables.length} tables`,form===i?"active":"")).join("")}</div>
    <div class="split wide"><div class="card"><div class="row"><h2>${stage.form} decisions</h2>${ai("explain","Explain with AI")}</div>
      ${changes(stage)}<p class="muted">${esc(project.scope)}</p></div>
    ${diagramCard(stage.form+" diagram",btn("stage","Save .puml"))}</div>` +codeBlock(stage.form+" DDL",stage.ddl,"stageSql");
}
function playground() {
  return `<div class="card"><div class="row"><h2>3NF tables</h2>${ai("synthesize","Generate AI rows")}${btn("rows","Edit rows")}${btn("reset","Reset database")}</div>
    <div class="links">${final().tables.map((t,i)=>btn("select"+i,t.name)).join("")}</div>
    <hr><div class="row"><h2>SQL editor</h2><span class="muted">Ctrl / ⌘ + Enter</span><button class="primary" data-act="run" id="run" disabled>Run SQL</button></div>
    <textarea id="query" aria-label="SQL editor" class="code" spellcheck="false">${esc(sql || selectTable(0))}</textarea>
    <p aria-live="polite" id="query-status" class="muted">Loading PostgreSQL…</p>
    <div id="results" class="tablebox"></div></div>` +codeBlock("Seed script",report.seed.sql,"seed");
}
function exportsPage() {
  const rows=Object.values(report.seed.rows).reduce((n,v)=>n+v.length,0);
  return `<div class="card"><div class="row"><h2>${esc(project.model.title)}</h2><span class="tag">Design report</span></div>
    <div class="stat"><b>${project.model.tables.length}</b>Initial tables</div>
    <div class="stat"><b>${final().tables.length}</b>3NF tables</div>
    <div class="stat"><b>${rows}</b>Sample rows</div>
    <hr><p>Includes the brief, assumptions, diagrams, normalization decisions, DDL and seed data. Playground experiments are temporary.</p>
    <p class="note">${esc(project.scope)}</p>
    <div class="row end">${btn("pdf","Print / Save PDF")}${btn("export","Download JSON","primary")}</div></div>
    <div class="card"><h2>Individual files</h2><p class="muted">Use the final schema in an empty database before loading the seed script.</p>
    <div class="links">${[["domain","Domain .puml"],["er","Initial ER .puml"],["initial","Initial SQL"],["finalEr","Final ER .puml"],["final","Final SQL"],["seed","Seed SQL"]].map(([k,v])=>btn(k,v)).join("")}</div></div>`;
}

const selectTable = i => `SELECT * FROM "${final().tables[i].name}" LIMIT 50;`;
function startDB() {
  resetDB();
  const status = $("#query-status"), run = $("#run"), results = $("#results");
  function fail(text) {
    resetDB();
    run.disabled = true;
    status.textContent=text+" Reset the database to retry.";
  }
  const active = worker = new Worker("/sql-worker.js",{type:"module"});
  active.onerror = e=>fail(e.message || "Database worker failed.");
  active.onmessage = ({data})=>{
    if (worker!==active) return;
    clearTimeout(timer);
    if (data.startup) return fail(data.error);
    run.disabled=false;
    if (data.ready) {
      status.textContent="Ready · In memory";
      return;
    }
    if (data.error) {
      status.textContent=data.error;
      return;
    }
    status.textContent=`${data.statements} statement(s) · Last result · ${data.count} rows returned · ${data.affected} affected`+
      (data.count>200?" · Showing first 200":"");
    const cell = v=>v===null?"NULL":typeof v==="object"?JSON.stringify(v):String(v);
    if (data.columns.length) results.innerHTML=`<table><thead><tr>${data.columns.map(c=>`<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>`+
      data.rows.map(r=>"<tr>"+data.columns.map(c=>`<td>${esc(cell(r[c]))}</td>`).join("")+"</tr>").join("")+"</tbody></table>";
  };
  timer=setTimeout(()=>fail("Database initialization timed out."),45000);
  worker.postMessage({setup:final().ddl+"\n"+report.seed.sql});
}
function runQuery() {
  if (!worker || $("#run").disabled) return;
  sql=$("#query").value;
  if (!sql.trim()) throw Error("Enter a SQL statement.");
  $("#run").disabled=true;
  $("#results").replaceChildren();
  $("#query-status").textContent="Running…";
  timer=setTimeout(()=>{
    resetDB();
    $("#query-status").textContent="Query stopped after 15 seconds. Reset to start a fresh database.";
  },15000);
  worker.postMessage({query:sql});
}
async function printProject() {
  const {model,initial,domain_puml,seed,stages}=report;
  const initialCount=model.tables.length;
  const section=(n,title,content)=>`<section><div class="kicker">FormalSpecGen &nbsp; / &nbsp; Database design &nbsp; · &nbsp; 0${n}</div>
    <h2>${esc(title)}</h2>${content}</section>`;
  let html=section(1,"Project brief",`<h1>${esc(model.title)}</h1><p>${esc(model.problem)}</p>
    <div class="metrics"><div><b>${initialCount}</b>initial tables</div>
      <div><b>${final().tables.length}</b>final tables</div><div><b>${model.requirements.length}</b>requirements</div>
      <div><b>${model.assumptions.length}</b>assumptions</div></div>
    <h2>Technical requirements</h2>${list(model.requirements)}<h2>Assumptions</h2>${list(model.assumptions)}
    <hr><p class="note">${esc(project.scope)}</p>`);
  html+=section(2,"Domain classes",`<img alt="Domain" src="${await svg(domain_puml)}"><h3>Declared dependencies</h3>`+
    model.tables.map(t=>`<p>${esc(t.name)} · ${esc(t.fds.map(f=>f.left.join(", ")+" → "+f.right.join(", ")).join(" · ")||"Primary key only")}</p>`).join(""));
  html+=section(3,"Initial relationships",`<img alt="Entity relationships" src="${await svg(initial.er_puml)}"><p>* Required field · PK Primary key · FK Foreign key</p>`);
  html+=section(4,"Initial PostgreSQL schema",`<pre>${esc(initial.ddl)}</pre>`);
  for (const [i,stage] of stages.entries()) {
    html+=section(i+5,stage.form+" · "+stage.tables.length+" tables",changes(stage)+
      `<img alt="${stage.form}" src="${await svg(stage.er_puml)}">`);
    if (i>0) html+=`<section><div class="kicker">Schema &nbsp; / &nbsp; ${stage.form}</div><h2>${stage.form} PostgreSQL DDL</h2><pre>${esc(stage.ddl)}</pre></section>`;
  }
  $("#print").innerHTML=html+section(8,"Sample data for the final schema",`<pre>${esc(seed.sql)}</pre>`);
  await Promise.all([...$("#print").querySelectorAll("img")].map(img=>img.decode()));
  window.print();
}
async function render(index=step) {
  if (index>=4) await complete();
  if ($("#query")) sql=$("#query").value;
  if (step===5) resetDB();
  step=index;
  $("#project-name").textContent=project.model.title;
  $("#counter").textContent=`Step 0${step+1} / 07`;
  $("h1").textContent=steps[step][1];
  $(".intro").textContent=steps[step][2];
  $("nav").innerHTML=steps.map(([title],i)=>`<button data-act="go${i}" ${step===i?'aria-current="step"':""}><b>${i+1}</b>${title}</button>`).join("");
  $("nav [aria-current]").scrollIntoView({block:"nearest",inline:"nearest"});
  $("#provider").textContent=provider ? "AI enabled · "+provider : "Local workspace";
  $("#provider-help").textContent=provider ? "Only AI actions contact your provider." : "Manual mode · No provider calls.";
  $("#space").innerHTML=[brief,domain,entity,()=>codeBlock("Initial DDL",project.initial.ddl,"initial"),normal,playground,exportsPage][step]();
  $("[data-act=back]").hidden=step===0;
  const next=$("[data-act=next]");
  next.hidden=step===6;
  next.textContent=step===6?"":steps[step+1][0]+"  →";
  $("#hint").textContent=step===5?"Leaving the playground clears your SQL changes.":"";
  window.scrollTo(0,0);
  if (step===1) await draw(project.domain_puml);
  if (step===2) await draw(project.initial.er_puml);
  if (step===4) await draw(report.stages[form].er_puml);
  if (step===5) startDB();
}
async function loadFile(file) {
  if (file.size>2000000) throw Error("Project file exceeds 2 MB.");
  const obj=JSON.parse(await file.text());
  const data=await call("design",{model:obj.model ?? obj});
  const rows=obj.seed?.rows;
  const extra=obj.stages?.flatMap(s=>s.commentary||[]);
  const imported=extra?.length?extra:undefined;
  const rebuilt=(rows||imported)?await call("build",{model:data.model,rows,notes:imported}):null;
  replace(data);
  report=rebuilt;
  dataRows=rows;
  notes=imported;
  await render(0);
}
async function updateRows(rows) {
  report=await call("build",{model:project.model,notes,rows});
  dataRows=rows;
}
function help() {
  dialog("Quick guide",`<p>Choose an example or open a JSON model. To use AI, run <code>formalspecgen-db serve --provider ollama</code> or choose <code>openai</code> or <code>glm</code>.</p>
    <p>Only use fictional data. An AI request sends the relevant brief, design or requirements to the configured provider. Review all proposals.</p>
    <h3>Editable PlantUML subset</h3>
    <pre>${esc('class "orders" {\n  id : integer <<PK1>>\n  user_id : integer\n  email : text?\n  \' fd user_id -> email\n}')}</pre>
    <p>Use lowercase snake_case names. Mark key columns in order with PK1, PK2 and so on. Append ? to a type for a nullable column. Each <code>' fd</code> line specifies a functional dependency.</p>
    <p>Add a reference outside the classes using <code>"orders" --&gt; "users" : user_id references id</code>. Both classes must exist. Separate composite key fields with commas.</p>
    <p>Supported types include integer, bigint, numeric, text, date, boolean and timestamptz. Imported SQL is discarded and regenerated. Save JSON before closing this tab.</p>`);
}
async function act(key,button) {
  const model=project.model;
  if (key==="help") return help();

  if (key==="close") return $("dialog").close();
  if (key==="apply-editor") {
    try {
      await editCallback(JSON.parse($("#model-editor").value));
    } catch(e) { $("#editor-error").textContent=e.message; return; }
    $("dialog").close();
    return render();
  }
  if (key==="new") {
    if (!confirm("Start a new database project? Save any changes before continuing.")) return;
    const blank={title:"Untitled project",problem:"Describe the application and its business rules.",
      requirements:["Replace this starting requirement with a business rule."],assumptions:[],
      tables:[{name:"item",columns:[{name:"id",type:"integer",nullable:false}],pk:["id"],fks:[],fds:[]}]};
    replace(await call("design",{model:blank}));
    await render(0);
    return;
  }
  if (key==="sample" || key==="draft") {
    if (!confirm("Replace the current project with a new design?")) return;
    const data=key==="draft" ? await call("draft",{problem:$("#problem").value}) :
      await call("design",{model:await call("example")});
    replace(data);
    return render(0);
  }
  if (key==="run") return runQuery();
  if (key==="reset") return render();
  if (key==="zoom") {
    button.textContent=$("#diagram").classList.toggle("zoom")?"Fit to view":"Actual size";
    return;
  }
  if (key.startsWith("select")) {
    $("#query").value=selectTable(Number(key.slice(6)));
    return;
  }
  if (!(await commit())) return;
  if (key==="save" || key==="export") {
    download("database-project.json",JSON.stringify(report??project),"application/json");
    return;
  }
  if (key==="edit" || key==="review") {
    const m=project.model;
    const review=key==="review";
    return editor(review?"Review the brief":"Edit relational model",review?
      {requirements:m.requirements,assumptions:m.assumptions}:m, async value=>{
        const changed=review?{...m,requirements:value.requirements,assumptions:value.assumptions}:value;
        replace(await call("design",{model:changed}));
      });
  }
  if (key==="rows") return editor("Edit synthetic rows",report.seed.rows,updateRows);
  if (key==="synthesize") {
    await updateRows((await call("synthesize",{model})).rows);
    return render();
  }
  if (key==="explain") {
    const result=await call("explain",{model});
    report=await call("build",{model,rows:dataRows,notes:result.notes});
    notes=result.notes;
    return render();
  }
  if (key==="pdf") return printProject();
  if (key==="next") return render(step+1);
  if (key==="back") return render(step-1);
  if (key.startsWith("go")) return render(Number(key.slice(2)));
  if (key.startsWith("form")) form=Number(key.slice(4));
  if (key.startsWith("tab")) tab=Number(key.slice(3));
  if (key==="domain") return download("domain.puml",project.domain_puml);
  if (key==="er") return download("initial.puml",project.initial.er_puml);
  if (key==="initial") return download("initial.sql",project.initial.ddl);
  if (key==="finalEr") return download("3nf.puml",final().er_puml);
  if (key==="final") return download("3nf.sql",final().ddl);
  if (key==="stage") return download(report.stages[form].form+".puml",report.stages[form].er_puml);
  if (key==="stageSql") return download(report.stages[form].form+".sql",report.stages[form].ddl);
  if (key==="seed") return download("seed.sql",report.seed.sql);
  return render();
}
async function perform(fn,label="") {
  if (busy) return;
  busy=true;
  $("#alert").hidden=true;
  $("#studio").inert=true;
  if (label) notify(label,0);
  try { await fn(); }
  catch(e) { error(e.message||String(e)); }
  finally { busy=false; $("#studio").inert=false; notify(""); }
}
document.addEventListener("click",e=>{
  const button=e.target.closest("button[data-act]");
  if (!button) return;
  const key=button.dataset.act;
  if (key==="open") return $("#file").click();
  perform(()=>act(key,button),["draft","explain","synthesize"].includes(key)?"Waiting for model…":key==="pdf"?"Preparing report…":"");
});
$("#file").addEventListener("change",e=>{
  const file=e.target.files[0]; e.target.value="";
  if (file) perform(()=>loadFile(file));
});
document.addEventListener("keydown",e=>{
  if (e.target.id==="query" && e.key==="Enter" && (e.ctrlKey||e.metaKey)) {
    e.preventDefault();
    perform(runQuery);
  }
});
perform(async()=>{
  replace(await call("design",{model:await call("example")}));
  await render();
});
