'use strict'
const {randomUUID}=require('node:crypto')
const {check,norm,allowed}=require('./policy.cjs')
const kinds=['Sheet','Report','Model','Schedule','Specification','Other']
const transitions={
 'Planned':{'Start work':'In progress'},
 'In progress':{'Submit for review':'Ready for review'},
 'Ready for review':{'Start review':'In review'},
 'In review':{'Request changes':'Changes requested','Complete review':'Reviewed'},
 'Changes requested':{'Resume work':'In progress'},
 'Reviewed':{'Reopen':'In progress'},'Issued':{'Start next revision':'In progress'}
}
function clean(v,max,required=false){
 check(v==null||typeof v==='string')
 const s=(v||'').trim().normalize('NFC')
 check((!required||s)&&s.length<=max&&!/[\x00-\x1f\x7f]/.test(s),'Invalid field',400)
 return s
}
function fields(x,p,folder){
 const code=clean(x.code,80,true),title=clean(x.title,220,true),kind=x.kind||'Sheet'
 const discipline=clean(x.discipline,50),pack=clean(x.pack,100),due=clean(x.due,10)
 check(kinds.includes(kind)&&(!due||(/^\d{4}-\d\d-\d\d$/.test(due)&&Number.isFinite(Date.parse(due))&&new Date(due).toISOString().slice(0,10)===due)))
 const assignee=norm(x.assignee),reviewer=norm(x.reviewer)
 for(const [who,right] of [[assignee,'edit'],[reviewer,'review']]){
  if(who)check(p.members.some(m=>m.email===who)&&allowed(p,who,folder,right))
 }
 return {code,title,kind,discipline,pack,due,assignee,reviewer}
}
function actions(item,email,can){
 if(item.status==='Issued')return can(item.folder,'manage')?['Start next revision']:[]
 const review=['Ready for review','In review'].includes(item.status)
 const permitted=review?item.reviewer===email&&can(item.folder,'review'):
   can(item.folder,'manage')||item.assignee===email&&can(item.folder,'edit')
 return permitted?Object.keys(transitions[item.status]):[]
}
module.exports=function mountRegister({app,pool,writePool,auth,load,store}){
 const path='/projects/:id/team-access/documents'
 async function handle(req,res){
  const id=Number(req.params.id),email=norm(req.user.email),cmd=req.method==='POST'?req.body:null
  const scoped=cmd&&writePool
  let db,result
  try{
   check(Number.isSafeInteger(id)&&id>0)
   db=scoped||await pool.connect()
   if(!scoped)await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
   if(cmd)await db.query('SELECT pg_advisory_xact_lock(193729,$1)',[id])
   const p=await load(db,id)
   const me=p.members.find(m=>m.email===email)
   check(me)
   const can=(folder,op)=>p.folders.some(f=>f.id===folder)&&allowed(p,email,folder,op)
   const folderName=f=>f.parent?folderName(p.folders.find(x=>x.id===f.parent))+' / '+f.name:f.name
   const folders=p.folders.filter(f=>can(f.id,'view')).map(f=>{
    const manage=can(f.id,'manage')
    const eligible=op=>manage?p.members.filter(m=>allowed(p,m.email,f.id,op)).map(m=>m.email):[]
    return {id:f.id,name:folderName(f),manage,recipients:eligible('download'),authors:eligible('edit'),reviewers:eligible('review')}
   })
   const paths=new Map([['','@root']])
   const tree=(await db.query('SELECT folders FROM bimchat_archive.projects WHERE project_id=$1',[id])).rows[0]?.folders||[]
   for(const f of tree)paths.set(f.path,f.id)
   const files=(await db.query('SELECT id,relative_path,current_version FROM cloud_files WHERE project_id=$1 ORDER BY relative_path',[id])).rows.flatMap(f=>{
    const parts=f.relative_path.replace(/\\/g,'/').normalize('NFC').split('/')
    if(parts.some(s=>!s||s==='.'||s==='..'||/_backup$/i.test(s)))return []
    const folder=paths.get(parts.slice(0,-1).join('/'))
    if(!folder||!can(folder,'view'))return []
    return [{id:f.id,path:parts.join('/'),version:f.current_version,folder}]
   })
   const getRows=async()=> (await db.query('SELECT data FROM bimchat_archive.documents WHERE project_id=$1 ORDER BY code',[id])).rows.map(x=>x.data)
   let rows=await getRows()
   const event=(action,note='')=>({at:new Date().toISOString(),email,action,note})
   if(cmd&&['checkPlans','bindPlans','previewSheets','publishSheets','getOutput','sheetPdf'].includes(cmd.op)){
    const pub=require('./publisher.cjs')
    const data=await (['getOutput','sheetPdf'].includes(cmd.op)?pub.download:pub.publish)({db,id,email,can,rows,cmd,store,event})
    if(!scoped)await db.query('COMMIT')
    return res.json(data)
   }
   const deliveries=async()=> (await db.query('SELECT data FROM bimchat_archive.transmittals WHERE project_id=$1 ORDER BY number DESC',[id])).rows.map(x=>x.data)
   const accessible=(t,who)=>t.parts.every(part=>{
    const r=rows.find(x=>x.id===part.id)
    return r&&p.members.some(m=>m.email===who)&&allowed(p,who,r.folder,'view')&&allowed(p,who,r.folder,'download')
   })
   if(cmd?.op==='transmit'){
    const number=clean(cmd.number,48,true).toUpperCase(),purpose=clean(cmd.purpose,240,true),recipient=norm(cmd.recipient)
    check(/^[A-Z0-9][A-Z0-9_.-]*$/.test(number)&&recipient&&Array.isArray(cmd.parts)&&cmd.parts.length&&cmd.parts.length<=100)
    check(new Set(cmd.parts.map(a=>a.id)).size===cmd.parts.length)
    const t={id:randomUUID(),number,recipient,...event('Transmitted',purpose),parts:[]}
    for(const ref of cmd.parts){
     const r=rows.find(x=>x.id===ref.id),issue=r?.issues?.at(-1)
     check(issue&&r.status==='Issued'&&can(r.folder,'manage')&&issue.run===ref.run&&issue.version===ref.version&&issue.label===ref.label&&r.revision===ref.revision)
     check(!r.marks?.some(m=>m.version===issue.version&&m.visibility!=='Personal'&&m.blocking&&!m.resolved))
     t.parts.push({id:r.id,code:issue.code,title:issue.title,version:issue.version,run:issue.run,label:issue.label,entries:issue.entries})
    }
    check(accessible(t,email)&&accessible(t,recipient))
    await db.query('INSERT INTO bimchat_archive.transmittals(project_id,number,data) VALUES($1,$2,$3)',[id,number,t])
   }else if(cmd?.op==='acknowledge'){
    const t=(await deliveries()).find(x=>x.id===cmd.delivery)
    check(t&&t.recipient===email&&accessible(t,email)&&!t.receipt)
    t.receipt=event('Receipt acknowledged')
    await db.query('UPDATE bimchat_archive.transmittals SET data=$3 WHERE project_id=$1 AND number=$2',[id,t.number,t])
   }else if(cmd){
    if(cmd.op==='create'){
     check(can(cmd.folder,'manage')&&Array.isArray(cmd.items)&&cmd.items.length>0&&cmd.items.length<=500)
     for(const x of cmd.items){
      const row={...fields(x,p,cmd.folder),folder:cmd.folder,id:randomUUID(),status:'Planned',revision:1,links:[],history:[event('Created')]}
      await db.query('INSERT INTO bimchat_archive.documents(project_id,id,code,data) VALUES($1,$2,$3,$4)',[id,row.id,row.code.toUpperCase(),row])
     }
    }else{
     const batch=cmd.op==='issuePackage',outer=cmd
     const parts=batch?cmd.parts:[cmd]
     check(Array.isArray(parts)&&parts.length>0&&parts.length<=100)
     const packId=batch?randomUUID():null,stamp=new Date().toISOString()
     if(batch)check(parts.length>=2&&new Set(parts.map(x=>x.id)).size===parts.length)
     let model
     for(const ref of parts){
     const cmd=batch?{op:'issue',id:ref.id,revision:ref.revision,version:ref.version,sum:ref.sum,label:outer.label,purpose:outer.purpose}:outer
     const item=rows.find(x=>x.id===cmd.id)
     check(item&&can(item.folder,'view')&&item.revision===cmd.revision)
     const manage=can(item.folder,'manage')
     const pub=item.publications?.at(-1),pdf=pub?.entries.find(e=>e.ext==='pdf')
     const marks=item.marks||=[],issues=item.issues||[]
     if(['mark','resolve','flag','share','progress','close','reply','verify','task','createTask'].includes(cmd.op)){
      check(item.kind==='Sheet'&&pdf&&cmd.sum===pdf.sum&&cmd.version===pub.version&&!['Issued','Reviewed'].includes(item.status))
      const reviewer=item.reviewer===email&&can(item.folder,'review')
      check(can(item.folder,'download')&&(reviewer||can(item.folder,'edit')||manage))
      const note=clean(cmd.note,500,['reply','mark','resolve'].includes(cmd.op))
      let m
      if(cmd.op==='mark'){
       const {x,y,w,h,shape='Box',left=false,up=false,visibility='Shared',blocking=false,priority='Normal',points=[],due='',assignee=''}=cmd
       check(['Shared','Personal'].includes(visibility)&&typeof blocking==='boolean'&&(!blocking||reviewer&&visibility==='Shared'))
       check(['Low','Normal','High'].includes(priority)&&(!due||typeof due==='string'&&/^\d{4}-\d\d-\d\d$/.test(due)&&Number.isFinite(Date.parse(due))))
       check(!assignee||visibility==='Shared'&&p.members.some(a=>a.email===assignee&&allowed(p,a.email,item.folder,'download')))
       check(['Box','Arrow','Cloud','Text','Freehand'].includes(shape)&&typeof left==='boolean'&&typeof up==='boolean')
       const unit=n=>Number.isFinite(n)&&n>=0&&n<=1
       check([x,y,w,h].every(unit)&&x+w<=1.000001&&y+h<=1.000001&&(['Arrow','Freehand'].includes(shape)?Math.hypot(w,h)>=.01:w>=.005&&h>=.005)&&marks.filter(a=>a.version===pub.version).length<1000)
       check(Array.isArray(points)&&(shape==='Freehand'?points.length>=2&&points.length<=256&&points.every(q=>Array.isArray(q)&&q.length===2&&q.every(unit)&&q[0]>=x-1e-6&&q[0]<=x+w+1e-6&&q[1]>=y-1e-6&&q[1]<=y+h+1e-6):!points.length))
       m={id:randomUUID(),x,y,w,h,shape,left,up,points,priority,due,assignee,category:clean(cmd.category,60),visibility,blocking,status:'Open',page:1,version:pub.version,sum:pdf.sum,...event('Markup',note)}
       item.marks=[...marks,m]
      }else{
       m=marks.find(m=>m.id===cmd.mark&&m.version===pub.version&&m.sum===pdf.sum)
       check(m&&(m.visibility!=='Personal'||m.email===email)&&m.status!=='Closed')
       if(cmd.op==='share'){check(m.visibility==='Personal');m.visibility='Shared'}
       if(cmd.op==='flag'){check(!m.resolved&&reviewer&&m.visibility!=='Personal'&&typeof cmd.blocking==='boolean');m.blocking=cmd.blocking}
       if(cmd.op==='progress'){check(!m.resolved);m.status='In Progress'}
       if(cmd.op==='resolve'){check(!m.resolved);m.resolved=event('Resolved',note);m.status='Resolved'}
       if(cmd.op==='close'){check(m.resolved&&(reviewer||m.email===email));m.status='Closed'}
       if(cmd.op==='task'||cmd.op==='createTask'){
        check(m.visibility!=='Personal'&&!m.task&&item.binding&&can(item.folder,'edit'))
        const file=item.binding.model,assignee=cmd.op==='createTask'?norm(cmd.assignee||email):email
        check(p.members.some(a=>a.email===assignee)&&allowed(p,assignee,item.folder,'view'))
        check((await db.query('SELECT id FROM revit_files WHERE id=$1 AND project_id=$2',[file,id])).rows.length===1)
        await require('./gate.cjs').guard(db,{method:'POST',route:{path:'/tasks'},user:{email},body:{project_name:p.name,file_id:file,assignee}})
        if(cmd.op==='task'){
         check(typeof cmd.task==='string'&&/^[a-zA-Z0-9_-]{1,100}$/.test(cmd.task))
         check((await db.query('SELECT id FROM tasks WHERE id=$1 AND project_name=$2 AND file_id=$3 FOR SHARE',[cmd.task,p.name,file])).rows.length===1)
         m.task=cmd.task
        }else{
         check(!m.resolved)
         const description='['+item.code+' · v'+pub.version+'] '+clean(cmd.description,500,true)
         const priority=cmd.priority||'Normal',due=clean(cmd.due,10)
         check(['Normal','High','Low'].includes(priority))
         check(!due||/^\d{4}-\d\d-\d\d$/.test(due)&&Number.isFinite(Date.parse(due))&&new Date(due).toISOString().slice(0,10)===due)
         m.task=randomUUID()
         await db.query(`INSERT INTO tasks(id,project_name,description,assignee,created_by,element_id,element_name,view_name,status,file_id,priority,due_date)
          VALUES ($1,$2,$3,$4,$5,-1,$6,$7,'Open',$8,$9,$10)`,[m.task,p.name,description,assignee,email,item.code,item.code+' - '+item.title,file,priority,due||null])
         await db.query(`INSERT INTO notifications(id,type,message,created_by,task_id,project_name)
          VALUES ($1,'NewTask',$2,$3,$4,$5)`,[randomUUID(),'New sheet task · '+item.code,email,m.task,p.name])
        }
       }
       if(cmd.op==='verify'){check(m.verify);m.verify=false}
       m.events=[...(m.events||[]),event(cmd.op==='flag'?(m.blocking?'Blocking':'Non-blocking'):cmd.op,note)]
      }
      if(m.visibility!=='Personal')item.history.push(event(cmd.op+' · v'+pub.version))
     }else if(cmd.op==='issue'){
      const label=clean(cmd.label,24,true).toUpperCase(),purpose=clean(cmd.purpose,140,true)
      check(manage&&item.status==='Reviewed'&&pdf&&cmd.version===pub.version&&cmd.sum===pdf.sum&&(item.kind==='Sheet'||(item.kind==='Report'&&item.estimate))&&pub.code===item.code)
      check(pub.stamp===label)
      check(item.reviewedRun===pub.run&&!marks.some(m=>m.version===pub.version&&m.visibility!=='Personal'&&m.blocking===true&&!m.resolved))
      check(/^[A-Z0-9][A-Z0-9._-]*$/.test(label)&&!issues.some(r=>r.label===label||r.version===pub.version))
      if(batch){model??=item.binding?.model??'estimates';check((item.binding?.model??'estimates')===model)}
      const released={...event('Issued',purpose),at:stamp,packId,stamp:pub.stamp,label,code:item.code,title:item.title,model:item.binding?.model??null,uid:item.binding?.uid??item.estimate,version:pub.version,run:pub.run,reviewer:item.reviewer,entries:pub.entries}
      item.issues=[...issues,released];item.status='Issued'
      item.history.push(event('Issued '+label+' · v'+pub.version,purpose))
     }else if(cmd.op==='edit'){
      check(manage&&['Planned','In progress','Changes requested'].includes(item.status))
      const next=fields(cmd.item,p,item.folder)
      check(!item.binding||next.kind==='Sheet')
      check(!item.estimate||(next.kind==='Report'&&next.code===item.code))
      const diff=Object.keys(next).filter(k=>next[k]!==item[k]).map(k=>k+': '+(item[k]||'—')+' → '+(next[k]||'—'))
      check(diff.length)
      Object.assign(item,next)
      item.history.push(event('Updated',diff.join(' · ')))
     }else if(cmd.op==='link'){
      check(manage||item.assignee===email&&can(item.folder,'edit'))
      check(['Planned','In progress','Changes requested'].includes(item.status))
      const file=files.find(f=>f.id===cmd.file&&f.version===cmd.version)
      check(file&&['Input','Output'].includes(cmd.kind))
      const link={kind:cmd.kind,file:file.id,version:file.version}
      check(!item.links.some(l=>l.kind===link.kind&&l.file===link.file&&l.version===link.version))
      item.links.push(link)
      item.history.push({...event('Linked '+link.kind),...link})
     }else{
      check(actions(item,email,can).includes(cmd.op))
      const note=clean(cmd.note,500,cmd.op==='Request changes')
      if(cmd.op==='Complete review'){
       check(!marks.some(m=>m.version===pub?.version&&m.visibility!=='Personal'&&m.blocking===true&&!m.resolved))
       item.reviewedRun=pub?.run||null
      }
      if(cmd.op==='Submit for review'){
       check(!issues.some(r=>r.version===pub?.version))
       check(item.reviewer&&p.members.some(m=>m.email===item.reviewer)&&allowed(p,item.reviewer,item.folder,'review'))
       const outputs=item.links.filter(l=>l.kind==='Output')
       check((item.publications?.length||outputs.length)&&outputs.every((l,index)=>outputs.slice(index+1).some(k=>k.file===l.file)||files.some(f=>f.id===l.file&&f.version===l.version&&allowed(p,item.reviewer,f.folder,'view'))))
      }
      item.status=transitions[item.status][cmd.op]
      item.history.push({...event(cmd.op,note),version:pub?.version,run:pub?.run,status:item.status})
     }
     item.revision++
     const updated=await db.query('UPDATE bimchat_archive.documents SET code=$3,data=$4 WHERE project_id=$1 AND id=$2 AND (data->>\'revision\')::int=$5 RETURNING id',[id,item.id,item.code.toUpperCase(),item,item.revision-1])
     check(updated.rows.length===1)
     }
    }
    rows=await getRows()
   }
   const visible=rows.filter(r=>can(r.folder,'view')).map(r=>{
    const manage=can(r.folder,'manage'),open=['Planned','In progress','Changes requested'].includes(r.status)
    const describe=l=>{
     const f=files.find(x=>x.id===l.file)
     return f?{...l,path:f.path,latest:f.version}:{kind:l.kind,action:l.action,at:l.at,email:l.email,path:'Restricted or unavailable'}
    }
    const controller=r.reviewer===email&&can(r.folder,'review')
    const annotate=can(r.folder,'download')&&(manage||controller||can(r.folder,'edit'))&&!['Issued','Reviewed'].includes(r.status)
    const taskMembers=annotate&&r.binding&&can(r.folder,'edit')?p.members.filter(a=>allowed(p,a.email,r.folder,'view')).map(a=>a.email):[]
    return {...r,controller,annotate,taskMembers,marks:(r.marks||[]).filter(m=>can(r.folder,'download')&&(m.visibility!=='Personal'||m.email===email)),issuer:manage,downloadable:can(r.folder,'download'),editable:manage&&open,linkable:open&&(manage||r.assignee===email&&can(r.folder,'edit')),actions:actions(r,email,can),links:r.links.map(describe),history:r.history.map(e=>e.file?describe(e):e)}
   })
   const transmittals=(await deliveries()).filter(t=>(t.email===email||t.recipient===email||t.parts.every(part=>can(rows.find(r=>r.id===part.id)?.folder,'manage')))&&accessible(t,email))
   result={folders,kinds,files,items:visible,email,transmittals}
   if(!scoped)await db.query('COMMIT')
  }catch(e){
   if(db&&!scoped)await db.query('ROLLBACK').catch(()=>{})
   return res.status(e.status||409).json({error:'Document unavailable'})
  }finally{if(db&&!scoped)db.release()}
  res.json(result)
 }
 app.get(path,auth,handle)
 app.post(path,auth,handle)
}