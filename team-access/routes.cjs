'use strict'
const policy=require('./policy.cjs')
const {check,norm}=policy
const {createHash}=require('node:crypto')
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex')
function run(p,email,cmd){
 const visible=policy.view(p,email)
 if(!cmd)return {body:visible}
 const q=policy.change(p,email,cmd)
 const preview=hash([p,cmd.op,cmd.id,cmd.team,cmd.email,cmd.name,cmd.role,cmd.level,cmd.folder,cmd.download,cmd.restricted,cmd.enabled,cmd.file,cmd.version,norm(email)])
 if(!cmd.confirm)return {body:{preview,summary:q.audit.at(-1).detail,changes:policy.impact(p,q,email)}}
 check(cmd.confirm===preview,'Review the updated permissions first',409)
 return {next:q,body:policy.view(q,email)}
}
async function load(c,id){
 const project=(await c.query('SELECT name FROM projects WHERE id=$1',[id])).rows[0]
 check(project,'Project unavailable',404)
 const rows=(await c.query('SELECT lower(user_email) AS email,role FROM project_members WHERE project_id=$1 ORDER BY user_email',[id])).rows
 const tree=(await c.query('SELECT folders FROM bimchat_archive.projects WHERE project_id=$1',[id])).rows[0]?.folders||[]
 const data=(await c.query('SELECT data FROM bimchat_archive.team_policies WHERE project_id=$1',[id])).rows[0]?.data||{}
 const paths=new Map(tree.map(f=>[f.path,f.id]))
 const folders=tree.map(f=>{
  const parent=f.path.includes('/')?paths.get(f.path.slice(0,f.path.lastIndexOf('/'))):null
  check(parent!==undefined,'Archive hierarchy unavailable',409)
  return {id:f.id,name:f.name,parent,restricted:data.restrictions?.[f.id]??!!f.restricted}
 })
 // Existing project administration is the only bootstrap authority. No inference from discipline.
 const owners=(await c.query('SELECT lower(o.email) AS email FROM bimchat_archive.org_owners o JOIN bimchat_archive.project_org po ON po.org_id=o.org_id WHERE po.project_id=$1',[id])).rows.map(x=>x.email)
 const members=rows.map(m=>({email:m.email,bootstrap:m.role==='BIM Manager',admin:m.role==='BIM Manager'||data.admins?.includes(m.email)===true,owner:owners.includes(m.email),role:data.roles?.[m.email]||'Viewer'}))
 paths.set('','@root');folders.unshift({id:'@root',name:'Project root',parent:null,restricted:false})
 const records=(await c.query('SELECT f.id,f.file_name,f.relative_path,ARRAY(SELECT version FROM file_versions v WHERE v.cloud_file_id=f.id UNION SELECT f.current_version ORDER BY 1 DESC) AS versions FROM cloud_files f WHERE f.project_id=$1 ORDER BY f.id',[id])).rows
 const files=records.flatMap(row=>{
  const parts=row.relative_path.replace(/\\/g,'/').normalize('NFC').split('/')
  if(parts.some(x=>!x||x==='.'||x==='..')||parts.pop()!==row.file_name||!row.file_name.toLowerCase().endsWith('.rvt'))return []
  const folder=paths.get(parts.join('/'))
  return folder?[{id:String(row.id),name:row.file_name,folder,versions:row.versions.map(Number).filter(v=>v>0)}]:[]
 })
 return {id,files,invites:(data.invites||[]).filter(i=>Date.parse(i.expires)>Date.now()&&!members.some(m=>m.email===i.email)),shares:data.shares||[],name:project.name,members,folders,teams:data.teams||[],grants:(data.grants||[]).filter(g=>folders.some(f=>f.id===g.folder)),revision:data.revision||1,audit:data.audit||[]}
}
async function transact(pool,id,email,cmd,resource=null,scoped=null){
 check(Number.isSafeInteger(id)&&id>0,'Invalid project',400)
 const c=scoped||await pool.connect()
 try{
  if(!scoped)await c.query('BEGIN ISOLATION LEVEL SERIALIZABLE')
  await c.query('SELECT pg_advisory_xact_lock(193729,$1)',[id])
  const p=await load(c,id)
  if(resource){
   const {file,version}=resource
   check(policy.versionAccess(p,email,file,version,'view'),'Version unavailable',404)
   const record=p.files.find(f=>f.id===file)
   const body={file,version,name:record.name,review:policy.versionAccess(p,email,file,version,'review'),download:policy.versionAccess(p,email,file,version,'download')}
   if(!scoped)await c.query('COMMIT');return body
  }
  if(cmd?.op==='invite'){
   check(p.members.some(m=>m.email===norm(email)&&m.admin))
   check((await c.query('SELECT 1 FROM users WHERE lower(email)=$1',[norm(cmd.email)])).rowCount===1,'Account unavailable',400)
  }
  const {body,next}=run(p,email,cmd)
  if(next){
   const {revision,teams,grants,audit,shares,invites}=next
   const admins=next.members.filter(m=>m.admin&&!m.bootstrap).map(m=>m.email)
   const roles=Object.fromEntries(next.members.map(m=>[m.email,m.role]))
   const restrictions=Object.fromEntries(next.folders.map(f=>[f.id,f.restricted]))
   await c.query('INSERT INTO bimchat_archive.team_policies(project_id,data) VALUES($1,$2) ON CONFLICT(project_id) DO UPDATE SET data=excluded.data',[id,{revision,teams,grants,audit,roles,restrictions,admins,shares,invites}])
  }
  if(!scoped)await c.query('COMMIT');return body
 }catch(e){if(!scoped)await c.query('ROLLBACK').catch(()=>{});throw e}finally{if(!scoped)c.release()}
}
function mount({app,pool,auth,writePool=null,store}){
 app.get('/invitations',auth,async(req,res)=>{
  try{
   const email=norm(req.user.email)
   const {rows}=await pool.query(`SELECT t.project_id AS project,p.name,i->>'id' AS id,i->>'role' AS role,i->>'expires' AS expires,i->>'by' AS sender
    FROM bimchat_archive.team_policies t JOIN projects p ON p.id=t.project_id
    CROSS JOIN LATERAL jsonb_array_elements(t.data->'invites') i
    WHERE i->>'email'=$1 AND (i->>'expires')::timestamptz>now()
    AND NOT EXISTS (SELECT 1 FROM project_members m WHERE m.project_id=p.id AND lower(m.user_email)=$1)`,[email])
   res.json(rows)
  }catch{res.status(503).json({error:'Inbox unavailable'})}
 })
 app.post('/invitations/:project/:invite',auth,async(req,res)=>{
  let c
  try{
   const id=Number(req.params.project),email=norm(req.user.email),action=req.body?.action
   check(Number.isSafeInteger(id)&&id>0&&['accept','decline'].includes(action))
   c=await pool.connect()
   await c.query('BEGIN ISOLATION LEVEL SERIALIZABLE')
   if(writePool)await require('../scoped-api-v11/scope.cjs').ordinary(c,id,null)
   else await c.query('SELECT pg_advisory_xact_lock(193729,$1)',[id])
   const p=await load(c,id)
   const invitation=p.invites.find(i=>i.id===req.params.invite&&i.email===email)
   check(invitation&&Date.parse(invitation.expires)>Date.now()&&!p.members.some(m=>m.email===email))
   if(action==='accept'){
    check(p.members.some(m=>m.email===invitation.by&&m.admin))
    check(['Viewer','Reviewer','Contributor','Team Lead'].includes(invitation.role))
    check((await c.query('SELECT 1 FROM users WHERE lower(email)=$1 FOR SHARE',[email])).rowCount===1)
    await c.query("INSERT INTO project_members(project_id,user_email,role) VALUES($1,$2,'BIM Specialist')",[id,email])
   }
   const data=(await c.query('SELECT data FROM bimchat_archive.team_policies WHERE project_id=$1 FOR UPDATE',[id])).rows[0].data
   data.invites=p.invites.filter(i=>i.id!==invitation.id)
   if(action==='accept')data.roles={...data.roles,[email]:invitation.role}
   data.revision=p.revision+1
   data.audit=[...p.audit,{actor:email,op:action,detail:invitation.role,at:new Date().toISOString()}]
   await c.query('UPDATE bimchat_archive.team_policies SET data=$2 WHERE project_id=$1',[id,data])
   await c.query('COMMIT')
   res.json({action})
  }catch(e){if(c)await c.query('ROLLBACK').catch(()=>{});res.status(e.status||409).json({error:'Invitation unavailable'})}
  finally{if(c)c.release()}
 })
 require('./workspace.cjs').mount({app,pool,auth,load})
 warningRoutes({app,pool,writePool,auth})
 issueRoutes({app,pool,writePool,auth})
 quantityRoutes({app,pool,writePool,auth})
 estimateRoutes({app,pool,writePool,auth,store})
 timeRoutes({app,pool,writePool,auth})
 const control='/projects/:id/team-access/controls'
 async function controls(req,res){
  const id=Number(req.params.id),email=norm(req.user.email),write=req.method==='POST'
  const scoped=write&&writePool
  let db,result
  try{
   check(Number.isSafeInteger(id)&&id>0&&email)
   db=scoped||await pool.connect()
   if(!scoped)await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
   if(write)await db.query('SELECT pg_advisory_xact_lock(193729,$1)',[id])
   const p=await load(db,id),member=p.members.find(m=>m.email===email)
   check(member&&policy.allowed(p,email,'@root','view'))
   const admin=!!member.admin
   const row=(await db.query('SELECT revision,config FROM bimchat_archive.project_controls WHERE project_id=$1',[id])).rows[0]
   let revision=row?.revision||0,config=row?.config||{rules:[],phases:[],currency:'EUR'}
   if(write){
    check(admin&&policy.allowed(p,email,'@root','manage'))
    check(req.body?.revision===revision,'Configuration changed. Reload first.',409)
    if(Object.hasOwn(req.body,'schedule')){
     const schedule=req.body.schedule
     const valid=v=>check(v,'Invalid dates, links or dependencies in project plan.',400)
     valid(Array.isArray(schedule)&&schedule.length<=250)
     const ids=new Set(),tasks=new Set(),docs=new Set()
     const date=v=>typeof v==='string'&&/^20[0-9]{2}-[0-9]{2}-[0-9]{2}$/.test(v)&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString().startsWith(v)
     const clean=schedule.map(item=>{
      valid(item&&typeof item==='object')
      const {key,title,start,end,kind,after,owner,task,document,percent}=item
      valid(typeof key==='string'&&/^[a-zA-Z0-9_-]{1,60}$/.test(key)&&!ids.has(key))
      ids.add(key)
      valid(typeof title==='string'&&title.trim()&&title.length<=120&&!/[\x00-\x1f]/.test(title))
      valid(date(start)&&date(end)&&end>=start&&['Activity','Deliverable','Milestone'].includes(kind))
      valid(kind!=='Milestone'||start===end)
      valid(kind!=='Deliverable'||document)
      valid(Number.isInteger(percent)&&percent>=0&&percent<=100&&(kind!=='Milestone'||[0,100].includes(percent)))
      valid(typeof after==='string'&&typeof owner==='string'&&(!owner||p.members.some(m=>m.email===owner)))
      for(const ref of [task,document])valid(typeof ref==='string'&&ref.length<=128)
      if(task)tasks.add(task)
      if(document)docs.add(document)
      return {key,title:title.trim(),start,end,kind,after,owner,task,document,percent:task||document?0:percent}
     })
     for(const x of clean)if(x.after)valid(clean.some(y=>y.key===x.after&&y.end<x.start))
     if(tasks.size){
      const found=await db.query('SELECT id FROM tasks WHERE project_name=$1 AND id::text=ANY($2::text[])',[p.name,[...tasks]])
      valid(found.rows.length===tasks.size)
     }
     if(docs.size){
      const found=await db.query('SELECT id FROM bimchat_archive.documents WHERE project_id=$1 AND id::text=ANY($2::text[])',[id,[...docs]])
      valid(found.rows.length===docs.size)
     }
     config={...config,schedule:clean}
    }else{
    const {rules,phases,currency}=req.body
    const ok=v=>check(v,'Check phase dates, budgets and rules.',400)
    const label=v=>typeof v==='string'&&v.trim()&&v.length<=160&&!/[\x00-\x1f]/.test(v)
    const date=v=>typeof v==='string'&&/^\d{4}-\d\d-\d\d$/.test(v)&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString().startsWith(v)
    ok(Array.isArray(rules)&&rules.length<=100&&Array.isArray(phases)&&phases.length<=100&&typeof currency==='string'&&/^[A-Z]{3}$/.test(currency))
    const amount=n=>Number.isFinite(n)&&n>=0&&n<=1e8
    config={...config,currency,rules:rules.map(({category,key,op,value,severity})=>{
     ok(label(category)&&label(key)&&['Required','Equals','Contains','Min','Max'].includes(op)&&['Error','Warning'].includes(severity))
     ok(typeof value==='string'&&(op==='Required'||label(value))&&(!['Min','Max'].includes(op)||Number.isFinite(+value)))
     return {category,key,op,value:op==='Required'?'':value,severity}
    }),phases:phases.map(({name,start,end,hours,rate})=>{
     ok(label(name)&&date(start)&&date(end)&&start<=end&&Date.parse(end)-Date.parse(start)<=365*86400000&&amount(hours)&&amount(rate))
     return {name,start,end,hours,rate}
    }).sort((a,b)=>a.start.localeCompare(b.start))}
    if(Object.hasOwn(req.body,'information')){
     const input=req.body.information
     const valid=v=>check(v,'Check Psets, GUIDs, scopes and requirement labels.',400)
     valid(Array.isArray(input)&&input.length<=1000)
     const names=new Map(),guids=new Map(),keys=new Set()
     const cell=v=>typeof v==='string'&&v.length<=500&&!/[\x00-\x1f]/.test(v)
     config.information=input.map(x=>{
      valid(x&&Array.isArray(x.fields)&&x.fields.length===11&&x.fields.every(cell))
      const fields=x.fields.map(v=>v.trim())
      const [pset,name,type,scope,categories,entities,property,required,,,guid]=fields
      valid(pset&&name&&property&&['Yes','No'].includes(required)&&['Type','Instance'].includes(scope))
      valid(['Text','Integer','Yes/No','Number','Length','Area','Volume'].includes(type))
      valid(entities.split(/[,;]/).every(v=>/^Ifc[a-z0-9]+$/i.test(v.trim()))&&categories.split(/[,;]/).every(v=>v.trim()))
      valid([x.phase,x.discipline,x.prefix].every(v=>cell(v)&&v.length<=100)&&['Error','Warning'].includes(x.severity))
      valid(!guid||/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(guid)&&!/^0+$/.test(guid.replaceAll('-','')))
      const def=JSON.stringify([type,scope,categories,fields[9],guid]).toLowerCase(),n=name.toLowerCase()
      valid(!names.has(n)||names.get(n)===def);names.set(n,def)
      if(guid){valid(!guids.has(guid.toLowerCase())||guids.get(guid.toLowerCase())===n);guids.set(guid.toLowerCase(),n)}
      const key=JSON.stringify([pset,property,x.phase.trim(),x.discipline.trim()]).toLowerCase()
      valid(!keys.has(key));keys.add(key)
      return {fields,phase:x.phase.trim(),discipline:x.discipline.trim(),prefix:x.prefix,severity:x.severity}
     })
    }
    ok(config.phases.every((x,i,a)=>!i||x.start>a[i-1].end))
    }
    await db.query('INSERT INTO bimchat_archive.project_controls(project_id,revision,config) VALUES($1,$2,$3) ON CONFLICT(project_id) DO UPDATE SET revision=excluded.revision,config=excluded.config',[id,++revision,config])
   }
   result={revision,admin,rules:config.rules,...(admin?{phases:config.phases,currency:config.currency}:{})}
   if(req.query?.information==='1')result.information=config.information||[]
   if(req.query?.planning==='1'){
    const schedule=config.schedule||[]
    result.schedule=admin?schedule:schedule.map(({key,title,start,end,kind,after})=>({key,title,start,end,kind,after}))
    if(admin)result.people=p.members.map(m=>m.email)
   }
   if(!scoped)await db.query('COMMIT')
  }catch(e){
   if(db&&!scoped)await db.query('ROLLBACK').catch(()=>{})
   return res.status(e.status||409).json({error:e.status?e.message:'Project controls unavailable'})
  }finally{if(db&&!scoped)db.release()}
  res.json(result)
 }
 app.get(control,auth,controls);app.post(control,auth,controls)
 require('./documents.cjs')({app,pool,writePool,auth,load,store})
 const path='/projects/:id/team-access'
 async function handle(req,res){
  try{
   res.json(await transact(pool,Number(req.params.id),req.user.email,req.method==='GET'?null:req.body,null,req.method==='POST'?writePool:null))
  }catch(e){res.status(e.status||500).json({error:e.status?e.message:'Access service unavailable'})}
 }
 app.get(path+'/files/:file/versions/:version',auth,async(req,res)=>{
  try{
   res.set('Cache-Control','no-store').json(await transact(pool,Number(req.params.id),req.user.email,null,{file:req.params.file,version:Number(req.params.version)}))
  }catch(e){res.status(e.status||500).json({error:e.status?e.message:'Access service unavailable'})}
 })
 app.get(path,auth,handle);app.post(path,auth,handle)
}
function estimateRoutes({app,pool,writePool,auth,store}){
 const path='/projects/:id/team-access/estimates'
 const uuid=require('node:crypto').randomUUID
 async function handle(req,res){
  const project=Number(req.params.id),who=norm(req.user.email),cmd=req.method==='POST'?req.body:null
  const scoped=cmd&&writePool
  let db,out
  try{
   check(Number.isSafeInteger(project)&&project>0&&who)
   db=scoped||await pool.connect()
   if(!scoped)await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
   if(cmd)await db.query('SELECT pg_advisory_xact_lock(193729,$1)',[project])
   const p=await load(db,project),member=p.members.find(m=>m.email===who)
   check(member&&policy.allowed(p,who,'@root','view'))
   const manage=policy.allowed(p,who,'@root','manage'),download=policy.allowed(p,who,'@root','download')
   const org=(await db.query('SELECT org_id FROM bimchat_archive.project_org WHERE project_id=$1',[project])).rows[0]?.org_id
   const scope=org?'org:'+org:'project:'+project
   const templateAdmin=manage&&(!org||member.owner)
   const ok=x=>check(x,'Invalid estimate',400)
   const valid=(x,n)=>typeof x==='string'&&x.length<=n&&!/[\x00-\x1f]/.test(x)
   const style=o=>ok(o&&Array.isArray(o.columns)&&o.columns.every(k=>valid(k,30))&&Number.isInteger(o.decimals)&&o.decimals>=0&&o.decimals<=6&&Number.isInteger(o.font)&&o.font>=7&&o.font<=14&&typeof o==='object'&&JSON.stringify(o).length<780000&&(!o.logo||/^data:image\/(png|jpeg);base64,[a-zA-Z0-9+/=]+$/.test(o.logo))&&['A3','A4'].includes(o.paper)&&['portrait','landscape'].includes(o.orientation)&&/^#[0-9a-f]{6}$/i.test(o.color))
   let id=cmd?.id||req.query.id||null,notice=''
   if(id)ok(typeof id==='string'&&/^[a-f0-9-]{36}$/i.test(id))
   const stamp={by:who,at:new Date().toISOString()}
   if(cmd){
    check(manage)
    if(cmd.op==='template'){
     check(templateAdmin)
     ok(valid(cmd.name,60)&&cmd.name.trim())
     style(cmd.settings)
     await db.query('INSERT INTO bimchat_archive.report_templates(scope,name,settings) VALUES($1,$2,$3) ON CONFLICT(scope,name) DO UPDATE SET settings=excluded.settings',[scope,cmd.name.trim(),cmd.settings])
     notice='Template saved'
    }else{
     const latest=id?(await db.query('SELECT revision,data FROM bimchat_archive.estimate_versions WHERE project_id=$1 AND estimate=$2 ORDER BY revision DESC LIMIT 1',[project,id])).rows[0]:null
     check((!id||latest)&&cmd.revision===(latest?.revision||0),'Estimate changed. Reload first.',409)
     if(cmd.op==='save'){
      const b=cmd.estimate
      ok(b&&valid(b.name,160)&&b.name.trim()&&/^[A-Z]{3}$/.test(b.currency)&&Array.isArray(b.rows)&&b.rows.length<=3000&&JSON.stringify(b).length<4000000)
      style(b.settings)
      const seen=new Set()
      for(const r of b.rows){
       ok(['Chapter','Manual','Model','Calculated','Lump sum','Percentage','Composite'].includes(r.kind)&&valid(r.name,400)&&r.name.trim()&&valid(r.code,60)&&valid(r.unit,30)&&/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(r.ref)&&!seen.has(r.ref))
       seen.add(r.ref)
       ok(Number.isFinite(+r.rate)&&Number.isFinite(+r.qty)&&valid(r.expr,400)&&Array.isArray(r.parts)&&r.parts.every(x=>valid(x.name,140)&&valid(x.unit,30)&&Number.isFinite(+x.qty)&&Number.isFinite(+x.rate)))
       if(r.kind==='Model'){
        const a=r.source;ok(a&&Number.isInteger(a.model)&&Number.isInteger(a.version)&&valid(a.schedule,160)&&valid(a.ref,100))
        check(member.admin&&(await db.query('SELECT 1 FROM bimchat_archive.quantity_versions WHERE project_id=$1 AND model=$2 AND revision=$3',[project,a.model,a.version])).rows.length===1)
       }
      }
      id=id||uuid()
      await db.query('INSERT INTO bimchat_archive.estimate_versions(project_id,estimate,revision,data) VALUES($1,$2,$3,$4)',[project,id,cmd.revision+1,{...stamp,estimate:b}])
      notice='Estimate saved'
     }else{
      check(cmd.op==='publish'&&latest&&download)
      const b=latest.data.estimate,code=cmd.code?.trim()?.toUpperCase(),label='R'+latest.revision
      ok(/^[A-Z0-9][A-Z0-9_.-]{0,49}$/.test(code||'')&&typeof cmd.pdf==='string'&&cmd.pdf.length<16000000)
      const bytes=Buffer.from(cmd.pdf,'base64'),sum=createHash('sha256').update(bytes).digest('hex')
      ok(bytes.toString('ascii',0,5)==='%PDF-'&&bytes.toString('base64')===cmd.pdf)
      const old=(await db.query('SELECT data FROM bimchat_archive.documents WHERE project_id=$1 AND code=$2',[project,code])).rows[0]?.data
      check(!old||(old.estimate===id&&old.kind==='Report'&&old.folder==='@root'&&old.code===code&&['In progress','Changes requested'].includes(old.status)),'Code in use or review locked.',409)
      const event={at:stamp.at,email:who,action:'Published estimate '+label,note:b.name}
      const d=old||{id:uuid(),estimate:id,code,folder:'@root',kind:'Report',pack:'Cost',discipline:'Cost',due:'',assignee:who,reviewer:'',links:[],history:[],revision:0,publications:[]}
      check(!d.publications.some(v=>v.stamp===label),'This version is already published.',409)
      d.status='In progress';d.title=b.name;d.revision++;d.history.push(event)
      d.publications.push({...event,version:d.publications.length+1,run:sum,code,title:b.name,stamp:label,entries:[{sum,ext:'pdf',name:code+'-'+label+'.pdf',size:bytes.length}]})
      await store.put('documentation-v1/'+project+'/'+sum,bytes)
      if(old)await db.query('UPDATE bimchat_archive.documents SET data=$3 WHERE project_id=$1 AND id=$2',[project,d.id,d])
      else await db.query('INSERT INTO bimchat_archive.documents(project_id,id,code,data) VALUES($1,$2,$3,$4)',[project,d.id,code,d])
      notice=code+' '+label+' published to Documentation for review'
     }
    }
   }
   const list=(await db.query("SELECT DISTINCT ON (estimate) estimate AS id,revision,data->'estimate'->>'name' AS name FROM bimchat_archive.estimate_versions WHERE project_id=$1 ORDER BY estimate,revision DESC",[project])).rows
   id=id||list[0]?.id
   const latest=list.find(x=>x.id===id)
   check(!id||latest)
   const revision=Number(!cmd&&req.query.version||latest?.revision||0)
   const selected=id?(await db.query('SELECT data FROM bimchat_archive.estimate_versions WHERE project_id=$1 AND estimate=$2 AND revision=$3',[project,id,revision])).rows[0]?.data:null
   check(!id||selected)
   const versions=id?(await db.query("SELECT revision,data->>'at' AS at,data->>'by' AS author FROM bimchat_archive.estimate_versions WHERE project_id=$1 AND estimate=$2 ORDER BY revision DESC",[project,id])).rows:[]
   const templates=(await db.query('SELECT name,settings FROM bimchat_archive.report_templates WHERE scope=$1 ORDER BY name',[scope])).rows
   out={id,revision,estimate:selected?.estimate,list,versions,templates,manage,download,templateAdmin,admin:member.admin,company:!!org,project:p.name,notice}
   if(!scoped)await db.query('COMMIT')
  }catch(e){
   if(db&&!scoped)await db.query('ROLLBACK').catch(()=>{})
   return res.status(e.status||409).json({error:e.status?e.message:'Estimate unavailable.'})
  }finally{if(db&&!scoped)db.release()}
  if(!scoped)res.set('Cache-Control','no-store')
  res.json(out)
 }
 app.get(path,auth,handle);app.post(path,auth,handle)
}

function issueRoutes({app,pool,writePool,auth}){
 const url='/projects/:id/team-access/clash-issues'
 async function handle(req,res){
  const project=Number(req.params.id),who=norm(req.user.email),cmd=req.method==='POST'?req.body:null
  const scoped=cmd&&writePool
  let db,out
  try{
   check(Number.isSafeInteger(project)&&project>0&&who)
   db=scoped||await pool.connect()
   if(!scoped)await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
   if(cmd)await db.query('SELECT pg_advisory_xact_lock(193729,$1)',[project])
   const p=await load(db,project)
   check(p.members.some(m=>m.email===who))
   const folders=(await db.query('SELECT id,parent_id,name FROM project_folders WHERE project_id=$1',[project])).rows
   const tree=(await db.query('SELECT folders FROM bimchat_archive.projects WHERE project_id=$1',[project])).rows[0]?.folders||[]
   const list=(await db.query('SELECT id,file_name,folder_id FROM revit_files WHERE project_id=$1 ORDER BY file_name,id',[project])).rows
   const models=[]
   for(const m of list){
    const chain=[],seen=new Set()
    let n=m.folder_id
    while(n!=null){
     const part=folders.find(f=>f.id===n)
     if(!part||seen.has(n)||/[\\/]/.test(part.name)){chain.length=0;break}
     seen.add(n);chain.unshift(part.name);n=part.parent_id
    }
    const folder=m.folder_id==null?'@root':chain.length&&tree.find(f=>f.path===chain.join('/').normalize('NFC'))?.id
    if(!folder||!policy.allowed(p,who,folder,'view'))continue
    models.push({folder,id:m.id,name:m.file_name,publish:policy.allowed(p,who,folder,'edit'),review:policy.allowed(p,who,folder,'review'),manage:policy.allowed(p,who,folder,'manage')})
   }
   const byId=new Map(models.map(m=>[m.id,m]))
   const can=(a,right,email=who)=>byId.has(a.file)&&policy.allowed(p,email,byId.get(a.file).folder,right)
   const visible=pair=>pair.every(a=>can(a,'view'))
   const issues=(await db.query('SELECT data FROM bimchat_archive.clash_issues WHERE project_id=$1 ORDER BY updated_at DESC',[project])).rows.map(r=>r.data).filter(i=>visible(i.pair))
   const uuid=require('node:crypto').randomUUID
   const now=new Date().toISOString()
   const ok=x=>check(x,'Invalid issue data',400)
   const clean=(x,n)=>{ok(typeof x==='string'&&x.trim()&&x.length<=n&&!/[\x00-\x1f]/.test(x));return x.trim()}
   const camera=o=>{
    const vector=a=>Array.isArray(a)&&a.length===3&&a.every(v=>Number.isFinite(v)&&Math.abs(v)<1e7)
    ok(vector(o?.eye)&&vector(o.target)&&Math.hypot(...o.eye.map((v,i)=>v-o.target[i]))>.000001)
    return {eye:o.eye,target:o.target}
   }
   const fingerprint=pair=>hash(pair.map(x=>x.file+'/'+x.guid).sort())
   let changed=null
   if(cmd){
    let issue,action,note=''
    if(cmd.op==='create'||cmd.op==='bcf'){
     const imported=cmd.op==='bcf'
     ok(Array.isArray(cmd.pair)&&cmd.pair.length===2&&cmd.pair[0]?.file!==cmd.pair[1]?.file&&(imported||Number.isFinite(cmd.volume)&&cmd.volume>0))
     const pair=[]
     for(const a of cmd.pair){
      ok(Number.isInteger(a?.file)&&Number.isInteger(a.version)&&typeof a.guid==='string'&&/^[A-Za-z0-9_$]{22}$/.test(a.guid))
      check(can(a,'view'))
      if(imported){
       check(can(a,'edit'))
       const latest=(await db.query('SELECT max(version) AS v FROM viewer_versions WHERE file_id=$1',[a.file])).rows[0]?.v
       check(latest&&latest===a.version,'Update the model versions and retry.',409)
      }
      const ids=(await db.query('SELECT element_id,element_name FROM viewer_elements WHERE file_id=$1 AND version=$2 AND ifc_guid=$3 LIMIT 2',[a.file,a.version,a.guid])).rows
      check(ids.length===1&&Number(ids[0].element_id)>0,'No unique Revit mapping for this version.',409)
      pair.push({file:a.file,version:a.version,guid:a.guid,element:Number(ids[0].element_id),name:ids[0].element_name||'Element'})
     }
     const key=fingerprint(pair)
     check(!issues.some(i=>i.key===key),'This pair already has an issue. Refresh the list.',409)
     const target=pair.find(a=>a.file===cmd.target)
     ok(target)
     check(can(target,'edit'))
     const assignee=norm(cmd.assignee)
     check(p.members.some(m=>m.email===assignee)&&pair.every(a=>can(a,'view',assignee)))
     const title=clean(cmd.title,240),priority=cmd.priority||'Normal',task=uuid()
     ok(['Normal','High','Low'].includes(priority))
     await require('./gate.cjs').guard(db,{method:'POST',route:{path:'/tasks'},user:{email:who},body:{project_name:p.name,file_id:target.file,assignee}})
     issue={id:uuid(),key,title,task,volume:imported?null:cmd.volume,pair,target:target.file,createdBy:who,createdAt:now,camera:imported?null:camera(cmd.camera),history:[],revision:0,accepted:false}
     await db.query("INSERT INTO tasks(id,project_name,description,assignee,created_by,element_id,element_name,view_name,status,file_id,priority) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'Open',$9,$10)",[task,p.name,'[3D Issue] '+title,assignee,who,target.element,target.name,'BIMChat_'+task.slice(0,8),target.file,priority])
     await db.query("INSERT INTO notifications(id,type,message,created_by,task_id,project_name) VALUES ($1,'NewTask',$2,$3,$4,$5)",[uuid(),'New 3D issue · '+title,who,task,p.name])
     action='Created'
     if(imported){
      issue.geometry={at:now,status:'Unverified',versions:pair.map(a=>a.version),volume:null}
      action='Imported BCF';note=clean(cmd.note,300)
     }
     issues.unshift(issue)
    }else{
     issue=issues.find(i=>i.id===cmd.id)
     check(issue)
     check(issue.revision===cmd.revision,'Issue changed. Refresh the list.',409)
     const target=issue.pair.find(a=>a.file===issue.target)
     if(cmd.op==='bcfNote'){
      check(issue.pair.every(a=>can(a,'edit')))
      note=clean(cmd.note,300);action='Imported BCF'
      check(!issue.history.some(h=>h.action===action&&h.note===note),'Already imported.',409)
     }else if(['transfer','progress','close'].includes(cmd.op)){
      check(issue.pair.every(a=>can(a,'review'))&&!issue.accepted&&issue.management!=='Closed','Review permission and an open issue required.',403)
      note=clean(cmd.note,300)
      const task=(await db.query('SELECT status,assignee FROM tasks WHERE id=$1 AND file_id=$2 AND project_name=$3 FOR UPDATE',[issue.task,issue.target,p.name])).rows[0]
      check(task&&task.status!=='Closed','Open the linked task first.',409)
      const body={}
      if(cmd.op==='transfer'){
       const dest=byId.get(cmd.model)
       check(dest&&can({file:dest.id},'edit')&&can(target,'manage'))
       const discipline=clean(cmd.discipline,80)
       const assignee=norm(cmd.assignee)
       if(assignee){
        check(p.members.some(m=>m.email===assignee)&&[...issue.pair,{file:dest.id}].every(a=>can(a,'view',assignee)))
        body.assignee=assignee
       }
       const previous=issue.owner?.model||issue.target
       issue.owner={from:previous,model:dest.id,discipline,assignee:assignee||null}
       issue.management='Transferred'
       action='Transferred to #'+dest.id+' · '+discipline+' · '+(assignee||'Team')
      }else if(cmd.op==='close'){
       check(issue.geometry?.status==='Resolved','Only verified resolutions can be closed.',409)
       for(const [j,a] of issue.pair.entries()){
        const latest=await db.query('SELECT max(version) AS version FROM viewer_versions WHERE file_id=$1',[a.file])
        check(Number(latest.rows[0].version)===issue.geometry.versions[j],'A new version is awaiting verification.',409)
       }
       issue.management='Closed';issue.closedByReview=true;body.status='Closed';action='Closed'
      }else{
       issue.management='In Progress';body.status='InProgress';action='In Progress'
      }
      await require('./gate.cjs').guard(db,{method:'PUT',route:{path:'/tasks/:id'},params:{id:issue.task},user:{email:who},body})
      if(body.assignee)await db.query('UPDATE tasks SET assignee=$1 WHERE id=$2',[body.assignee,issue.task])
      if(body.status)await db.query('UPDATE tasks SET status=$1 WHERE id=$2',[body.status,issue.task])
     }else if(cmd.op==='viewpoint'){
      check(can(target,'edit'))
      issue.camera=camera(cmd.camera);action='Updated viewpoint'
     }else{
      ok(['accept','reopen'].includes(cmd.op))
      check(issue.pair.every(a=>can(a,'review')))
      const accept=cmd.op==='accept'
      check(accept?!issue.accepted&&issue.management!=='Closed':issue.accepted||issue.management==='Closed','Already updated',409)
      issue.management=accept?'Approved':'Open'
      if(accept)issue.approvedVolume=issue.geometry?.volume??issue.volume
      if(issue.geometry)issue.geometry.review=false
      note=clean(cmd.note,300)
      issue.accepted=accept;action=accept?'Accepted':'Reopened'
      const current=(await db.query('SELECT status FROM tasks WHERE id=$1 AND file_id=$2 AND project_name=$3 FOR UPDATE',[issue.task,issue.target,p.name])).rows[0]
      if(current&&(accept?current.status!=='Closed':issue.closedByReview&&current.status==='Closed')){
       await require('./gate.cjs').guard(db,{method:'PUT',route:{path:'/tasks/:id'},params:{id:issue.task},user:{email:who},body:{status:accept?'Closed':'Open'}})
       await db.query('UPDATE tasks SET status=$1 WHERE id=$2',[accept?'Closed':'Open',issue.task])
       issue.closedByReview=accept
      }
     }
    }
    issue.history.push({at:now,by:who,action,note,owner:issue.owner,versions:issue.geometry?.versions||issue.pair.map(x=>x.version)})
    issue.revision++
    changed=issue.id
    await db.query('INSERT INTO bimchat_archive.clash_issues(project_id,issue_key,data) VALUES($1,$2,$3) ON CONFLICT(project_id,issue_key) DO UPDATE SET data=excluded.data,updated_at=now()',[project,issue.key,issue])
   }
   const tasks=new Map((await db.query('SELECT id,assignee,status,file_id FROM tasks WHERE project_name=$1',[p.name])).rows.map(t=>[t.id,t]))
   out={registerVersion:1,changed,models:models.map(m=>({id:m.id,name:m.name,edit:m.publish,manage:m.manage,review:m.review,members:p.members.filter(x=>can({file:m.id},'view',x.email)).map(x=>x.email)})),issues:issues.map(i=>{
    const t=tasks.get(i.task)
    const visibleOwner=o=>!o||byId.has(o.model)
    const safeOwner=o=>o&&byId.has(o.from)?o:o?{...o,from:null}:null
    const history=i.history.map(h=>visibleOwner(h.owner)?{...h,owner:safeOwner(h.owner)}:{at:h.at,by:h.by,action:'Restricted assignment',note:''})
    return {...i,history,owner:visibleOwner(i.owner)?safeOwner(i.owner):null,management:i.accepted?'Approved':i.management||'Open',geometry:i.geometry||{status:'Present',volume:i.volume,versions:i.pair.map(a=>a.version)},taskStatus:t?.file_id===i.target?t.status:'Missing task',assignee:t?.file_id===i.target?t.assignee:null}
   })}
   if(!scoped)await db.query('COMMIT')
  }catch(e){
   if(db&&!scoped)await db.query('ROLLBACK').catch(()=>{})
   return res.status(e.status||409).json({error:e.status?e.message:'Issue unavailable.'})
  }finally{if(db&&!scoped)db.release()}
  if(!scoped)res.set('Cache-Control','no-store')
  res.json(out)
 }
 app.get(url,auth,handle);app.post(url,auth,handle)
}
function quantityRoutes({app,pool,writePool,auth}){
 const url='/projects/:id/team-access/quantities'
 async function handle(req,res){
  const project=Number(req.params.id),who=norm(req.user.email),cmd=req.method==='POST'?req.body:null
  const scoped=cmd&&writePool
  let db,out
  try{
   check(Number.isSafeInteger(project)&&project>0&&who)
   db=scoped||await pool.connect()
   if(!scoped)await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
   if(cmd)await db.query('SELECT pg_advisory_xact_lock(193729,$1)',[project])
   const p=await load(db,project)
   check(p.members.some(m=>m.email===who))
   const folders=(await db.query('SELECT id,parent_id,name FROM project_folders WHERE project_id=$1',[project])).rows
   const tree=(await db.query('SELECT folders FROM bimchat_archive.projects WHERE project_id=$1',[project])).rows[0]?.folders||[]
   const list=(await db.query('SELECT id,file_name,folder_id FROM revit_files WHERE project_id=$1 ORDER BY file_name,id',[project])).rows
   const models=[]
   for(const m of list){
    const chain=[],seen=new Set()
    let n=m.folder_id
    while(n!=null){
     const part=folders.find(f=>f.id===n)
     if(!part||seen.has(n)||/[\\/]/.test(part.name)){chain.length=0;break}
     seen.add(n);chain.unshift(part.name);n=part.parent_id
    }
    const folder=m.folder_id==null?'@root':chain.length&&tree.find(f=>f.path===chain.join('/').normalize('NFC'))?.id
    if(!folder||!policy.allowed(p,who,folder,'view'))continue
    models.push({id:m.id,name:m.file_name,publish:policy.allowed(p,who,folder,'edit'),review:policy.allowed(p,who,folder,'review'),manage:policy.allowed(p,who,folder,'manage')})
   }
   const model=Number(cmd?.model??req.query.model??models[0]?.id)
   if(!models.length&&!cmd&&!req.query.model)out={models}
   else{
    const rights=models.find(m=>m.id===model);check(rights)
    const params=[project,model]
    const latest=(await db.query('SELECT model,max(revision) AS revision FROM bimchat_archive.quantity_versions WHERE project_id=$1 GROUP BY model',[project])).rows
    for(const m of models)m.version=latest.find(v=>v.model===m.id)?.revision||0
    let revision=Number(!cmd&&req.query.version||rights.version)
    check(Number.isSafeInteger(revision)&&revision>=0)
    let data=revision?(await db.query('SELECT data FROM bimchat_archive.quantity_versions WHERE project_id=$1 AND model=$2 AND revision=$3',[...params,revision])).rows[0]?.data:{prices:[]}
    check(data,'Missing quantity version',404)
    if(cmd){
     check(cmd.revision===revision,'Refresh to load the latest version.',409)
     const ok=b=>check(b,'Invalid quantity data.',400)
     const str=(x,n=400)=>typeof x==='string'&&x.length<=n&&!x.includes('\0')
     const num=x=>Number.isFinite(x)&&Math.abs(x)<1e20
     const validMap=v=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.entries(v).every(([k,x])=>str(k)&&!['prototype','constructor','__proto__'].includes(k)&&(x===null||num(x)))
     if(cmd.op==='prices'){
      check(rights.manage&&data.book)
      ok(Array.isArray(cmd.prices)&&cmd.prices.length<=5000)
      const seen=new Set()
      for(const x of cmd.prices){
       ok(str(x.code,80)&&x.code.trim()&&!seen.has(x.code)&&str(x.name)&&str(x.unit,30)&&x.unit.trim()&&str(x.currency,10)&&x.currency.trim()&&num(x.rate)&&x.rate>=0&&str(x.edition,128))
       seen.add(x.code)
      }
      data.prices=cmd.prices
     }else{
      check(rights.publish&&(cmd.op==='publish'||cmd.op==='rules'&&data.book))
      let b=cmd.book
      ok(b?.version===2&&Array.isArray(b.sets)&&b.sets.length&&Number.isInteger(b.index)&&b.sets[b.index]&&JSON.stringify(b).length<=60000)
      if(cmd.op==='publish'){
       const snap=cmd.snapshot
       ok(Array.isArray(snap?.rows)&&snap.rows.length<=50000&&Array.isArray(snap.categories)&&snap.categories.every(c=>Number.isInteger(c.id)&&str(c.name))&&snap.typeVars&&Object.values(snap.typeVars).every(validMap))
       const ids=new Set()
       for(const x of snap.rows){
        ok(Number.isSafeInteger(x.id)&&!ids.has(x.id)&&Number.isInteger(x.cid)&&Number.isInteger(x.tid)&&str(x.uid)&&str(x.category)&&validMap(x.vals))
        ids.add(x.id)
       }
       data.snapshot=snap
       data.publishedAt=new Date().toISOString()
      }
      for(const s of b.sets){
       ok(str(s.name)&&str(s.currency,10)&&str(s.filter)&&Array.isArray(s.ids)&&s.ids.length&&s.ids.every(id=>Number.isInteger(id))&&Array.isArray(s.fields)&&s.fields.length&&Array.isArray(s.rules))
       for(const f of s.fields)ok(str(f.ref)&&str(f.name)&&str(f.expr)&&str(f.unit)&&['Variable','Component'].includes(f.kind)&&num(Number(f.rate))&&+f.rate>=0&&(!f.code||str(f.code,80)))
       for(const r of s.rules)ok(str(r.name)&&str(r.left)&&str(r.right)&&str(r.tol)&&['=','!=','>','<','>=','<='].includes(r.op)&&['Error','Warning','Info'].includes(r.severity))
       if(cmd.op==='rules')ok(s.ids.every(id=>data.snapshot.categories.some(c=>c.id===id)))
      }
      data.book=b
     }
     data.event={op:cmd.op,at:new Date().toISOString(),who}
     check(Buffer.byteLength(JSON.stringify(data))<20000000,'Select fewer categories.',413)
     await db.query('INSERT INTO bimchat_archive.quantity_versions(project_id,model,revision,data) VALUES($1,$2,$3,$4)',[...params,++revision,data])
     rights.version=revision
    }
    const history=(await db.query("SELECT revision,data->'event' AS event FROM bimchat_archive.quantity_versions WHERE project_id=$1 AND model=$2 ORDER BY revision DESC LIMIT 100",params)).rows
    out={models,model,revision,history,...data}
   }
   if(!scoped)await db.query('COMMIT')
  }catch(e){
   if(db&&!scoped)await db.query('ROLLBACK').catch(()=>{})
   return res.status(e.status||409).json({error:e.status?e.message:'Could not access quantity data. Refresh and retry.'})
  }finally{if(db&&!scoped)db.release()}
  if(!scoped)res.set('Cache-Control','no-store')
  res.json(out)
 }
 app.get(url,auth,handle);app.post(url,auth,handle)
}
function warningRoutes({app,pool,writePool,auth}){
 const url='/projects/:id/team-access/warnings'
 async function handle(req,res){
  const project=Number(req.params.id),who=norm(req.user.email),cmd=req.method==='POST'?req.body:null
  const scoped=cmd&&writePool
  let db,out
  try{
   check(Number.isSafeInteger(project)&&project>0&&who)
   db=scoped||await pool.connect()
   if(!scoped)await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
   if(cmd)await db.query('SELECT pg_advisory_xact_lock(193729,$1)',[project])
   const p=await load(db,project)
   check(p.members.some(m=>m.email===who))
   const folders=(await db.query('SELECT id,parent_id,name FROM project_folders WHERE project_id=$1',[project])).rows
   const tree=(await db.query('SELECT folders FROM bimchat_archive.projects WHERE project_id=$1',[project])).rows[0]?.folders||[]
   const list=(await db.query('SELECT id,file_name,folder_id FROM revit_files WHERE project_id=$1 ORDER BY file_name,id',[project])).rows
   const models=[]
   for(const m of list){
    const chain=[],seen=new Set()
    let n=m.folder_id
    while(n!=null){
     const part=folders.find(f=>f.id===n)
     if(!part||seen.has(n)||/[\\/]/.test(part.name)){chain.length=0;break}
     seen.add(n);chain.unshift(part.name);n=part.parent_id
    }
    const folder=m.folder_id==null?'@root':chain.length&&tree.find(f=>f.path===chain.join('/').normalize('NFC'))?.id
    if(!folder||!policy.allowed(p,who,folder,'view'))continue
    models.push({id:m.id,name:m.file_name,publish:policy.allowed(p,who,folder,'edit'),review:policy.allowed(p,who,folder,'review'),manage:policy.allowed(p,who,folder,'manage')})
   }
   const model=Number(cmd?.model??req.query.model??models[0]?.id)
   if(!models.length&&!cmd&&!req.query.model)out={models}
   else{
    const rights=models.find(m=>m.id===model);check(rights)
    const params=[project,model]
    const current=(await db.query('SELECT revision,data FROM bimchat_archive.warning_scans WHERE project_id=$1 AND model=$2 ORDER BY revision DESC LIMIT 1',params)).rows[0]
    let revision=current?.revision||0
    let {rows=[],rules={},scan=0}=current?.data||{}
    if(cmd){
     check(cmd.revision===revision,'Refresh the warning list.',409)
     const at=new Date().toISOString(),event={op:cmd.op,at,who}
     if(cmd.op==='publish'){
      check(rights.publish&&Array.isArray(cmd.rows)&&cmd.rows.length<=15000)
      const previous=new Map(rows.map(r=>[r.key,r])),keys=new Set()
      const seen=new Set((await db.query('SELECT DISTINCT item->>\'key\' AS key FROM bimchat_archive.warning_scans w CROSS JOIN LATERAL jsonb_array_elements(w.data->\'rows\') item WHERE project_id=$1 AND model=$2 AND data->\'event\'->>\'op\'=\'publish\'',params)).rows.map(x=>x.key))
      const refs=a=>{
       check(Array.isArray(a)&&a.length<=5000)
       return a.map(e=>{check(/^-?\d{1,20}$/.test(e.id)&&typeof e.uid==='string'&&e.uid.length<=150&&typeof e.category==='string'&&e.category.length<=250);return {id:String(e.id),uid:e.uid,category:e.category}})
      }
      rows=cmd.rows.map(r=>{
       check(/^[a-f0-9]{64}$/.test(r.key)&&!keys.has(r.key)&&Number.isInteger(r.count)&&r.count>0&&r.count<=100000)
       check(typeof r.kind==='string'&&/^[a-f0-9-]{36}$/.test(r.kind)&&typeof r.desc==='string'&&r.desc.length<=12000)
       keys.add(r.key)
       const old=previous.get(r.key),failing=refs(r.failing),additional=refs(r.additional)
       const same=old&&old.count===r.count&&old.desc===r.desc&&old.kind===r.kind&&['failing','additional'].every(k=>JSON.stringify(old[k].map(e=>[e.id,e.uid]))===JSON.stringify(r[k].map(e=>[String(e.id),e.uid])))&&!r.invalidated
       return {key:r.key,kind:r.kind,count:r.count,desc:r.desc,failing,additional,status:same?'Existing':seen.has(r.key)?'Reopened':'New',approval:same?old.approval:null}
      })
      scan++
      event.resolved=[...previous.values()].filter(r=>!keys.has(r.key)).map(r=>({key:r.key,desc:r.desc,count:r.count}))
     }else{
      const note=String(cmd.note||'').trim()
      check(note.length>=1&&note.length<=500&&Array.isArray(cmd.keys)&&cmd.keys.length>0&&cmd.keys.length<=15000)
      const keys=new Set(cmd.keys),target=rows.filter(r=>keys.has(r.key))
      check(target.length===cmd.keys.length)
      Object.assign(event,{note,keys:cmd.keys,descriptions:[...new Set(target.map(r=>r.desc))]})
      if(cmd.op==='severity'){
       check(rights.manage&&['Low','Normal','High','Critical'].includes(cmd.level))
       for(const r of target)rules[r.kind]=cmd.level
       event.level=cmd.level
      }else{
       check(rights.review&&['approve','revoke'].includes(cmd.op))
       for(const r of target){check(Boolean(r.approval)===(cmd.op==='revoke'));r.approval=cmd.op==='approve'?{at,who,note}:null}
      }
     }
     event.total=rows.reduce((s,r)=>s+r.count,0)
     event.active=rows.reduce((s,r)=>s+(r.approval?0:r.count),0)
     event.scan=scan
     await db.query('INSERT INTO bimchat_archive.warning_scans(project_id,model,revision,data) VALUES($1,$2,$3,$4)',[...params,++revision,{event,scan,rows,rules}])
    }
    const history=(await db.query('SELECT revision,data->\'event\' AS event FROM bimchat_archive.warning_scans WHERE project_id=$1 AND model=$2 ORDER BY revision DESC LIMIT 100',params)).rows
    out={models,model,revision,scan,rows,rules,history}
   }
   if(!scoped)await db.query('COMMIT')
  }catch(e){
   if(db&&!scoped)await db.query('ROLLBACK').catch(()=>{})
   return res.status(e.status||409).json({error:'Check model permissions and refresh the latest scan.'})
  }finally{if(db&&!scoped)db.release()}
  res.json(out)
 }
 app.get(url,auth,handle);app.post(url,auth,handle)
}
function timeRoutes({app,pool,writePool,auth}){
 const path='/projects/:id/team-access/time'
 async function handle(req,res){
  const id=Number(req.params.id),email=norm(req.user.email),write=req.method==='POST'
  let db,out
  const scoped=write&&writePool
  try{
   check(Number.isSafeInteger(id)&&id>0&&email)
   db=scoped||await pool.connect()
   if(!scoped)await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
   const p=await load(db,id),me=p.members.find(m=>m.email===email)
   check(me)
   const models=new Map((await db.query('SELECT id,file_name FROM revit_files WHERE project_id=$1',[id])).rows.map(m=>[m.id,m.file_name]))
   async function visible(model){
    if(model==null)return true
    if(!models.has(model))return false
    try{await require('./gate.cjs').guard(db,{method:'GET',route:{path:'/revit-panel/:fileId'},params:{fileId:model},user:{email},body:{}});return true}
    catch(e){if(e.status===403||e.status===404)return false;throw e}
   }
   if(write){
    const rows=req.body?.rows,now=Math.floor(Date.now()/1000)
    check(Array.isArray(rows)&&rows.length>0&&rows.length<=360,'Invalid batch',400)
    const checked=new Set(),ticks=new Set()
    for(const r of rows){
     check(Number.isSafeInteger(r?.tick)&&r.tick%5===0&&r.tick<=now&&r.tick>=now-86400*90&&!ticks.has(r.tick)&&/^[a-f0-9]{32}$/i.test(r.entry)&&
       (r.activity==='External'?r.model===null:['Revit','Consultation','Processing'].includes(r.activity)&&Number.isSafeInteger(r.model)),'Invalid interval',400)
     ticks.add(r.tick)
     if(!checked.has(r.model)){check(await visible(r.model));checked.add(r.model)}
    }
    const args=[email,id],values=rows.map((r,i)=>{
     args.push(r.tick,r.model,r.activity,r.entry)
     return '($1,$2,'+[3,4,5,6].map(n=>'$'+(n+i*4)).join(',')+')'
    })
    await db.query('INSERT INTO bimchat_archive.work_time(email,project_id,tick,model,activity,entry) VALUES '+values.join(',')+' ON CONFLICT(email,tick) DO NOTHING',args)
    const saved=await db.query('SELECT tick,entry FROM bimchat_archive.work_time WHERE email=$1 AND tick=ANY($2::bigint[])',[email,[...ticks]])
    const keys=new Map(saved.rows.map(x=>[Number(x.tick),x.entry.replaceAll('-','')]))
    out={accepted:rows.filter(r=>keys.get(r.tick)===r.entry.toLowerCase()).map(r=>r.entry),conflicts:rows.length-saved.rows.filter(x=>rows.some(r=>r.entry.toLowerCase()===x.entry.replaceAll('-',''))).length}
   }else{
    const from=Number(req.query.from),to=Number(req.query.to),zone=req.query.zone||'UTC'
    check(Number.isSafeInteger(from)&&Number.isSafeInteger(to)&&from>0&&to>from&&to-from<=367*86400&&/^[A-Za-z0-9_+/-]{1,80}$/.test(zone),'Invalid range',400)
    const teams=p.teams.filter(t=>me.admin||t.people.some(a=>a.email===email&&a.role==='Team Lead'))
    const users=me.admin?null:[...new Set([email,...teams.flatMap(t=>t.people.map(x=>x.email))])]
    const result=await db.query(`SELECT email,model,activity,to_char(to_timestamp(tick) AT TIME ZONE $4,'YYYY-MM-DD') AS day,count(*)::int*5 AS seconds
     FROM bimchat_archive.work_time WHERE project_id=$1 AND tick>=$2 AND tick<$3 AND ($5::text[] IS NULL OR email=ANY($5::text[]))
     GROUP BY email,model,activity,day ORDER BY day DESC,email`,[id,from,to,zone,users])
    const permitted=new Set()
    for(const model of new Set(result.rows.map(x=>x.model)))if(await visible(model))permitted.add(model)
    out={email,scope:me.admin?'Project':teams.length?'Team':'Personal',teams:teams.map(t=>({name:t.name,people:t.people.map(a=>a.email)})),rows:result.rows.filter(x=>permitted.has(x.model)).map(x=>({...x,name:models.get(x.model)||'Outside Revit'}))}
   }
   if(!scoped)await db.query('COMMIT')
  }catch(e){
   if(db&&!scoped)await db.query('ROLLBACK').catch(()=>{})
   return res.status(e.status||409).json({error:'Time request unavailable'})
  }finally{if(db&&!scoped)db.release()}
  res.json(out)
 }
 app.get(path,auth,handle);app.post(path,auth,handle)
}
module.exports={mount,run,transact,load}
