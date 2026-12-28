'use strict'
const {randomUUID,createHash}=require('node:crypto')
const {norm,check,allowed}=require('./policy.cjs')
const validName=x=>typeof x==='string'&&x.trim().length>0&&x.length<=90&&!/[\x00-\x1f]/.test(x)
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(x)
const digest=x=>'home:'+createHash('sha256').update(JSON.stringify(x)).digest('hex')
async function directory(db,email,cmd,load){
 const rows=async(sql,...args)=>(await db.query(sql,args)).rows
 if(cmd){
  const {op,id,revision,name,role,project}=cmd
  if(op==='create'){
   check(validName(name),'Invalid company name',400)
   await rows('INSERT INTO bimchat_archive.companies(id,name,owner_email) VALUES($1,$2,$3)',randomUUID(),name.trim(),email)
  }else{
   check(uuid(id))
   const c=(await rows('SELECT * FROM bimchat_archive.companies WHERE id=$1 FOR UPDATE',id))[0]
   check(c)
   const owner=c.owner_email===email
   const people=await rows("SELECT *,expires>now() AS active FROM bimchat_archive.company_people WHERE company=$1",id)
   const self=people.find(x=>x.email===email)
   const manager=owner||self?.accepted&&self.role==='Manager'
   const target=norm(cmd.email)
   const person=people.find(x=>x.email===target)
   if(op==='accept'||op==='decline'){
    check(self&&!self.accepted&&self.active)
    await rows(op==='accept'?'UPDATE bimchat_archive.company_people SET accepted=true WHERE company=$1 AND email=$2':'DELETE FROM bimchat_archive.company_people WHERE company=$1 AND email=$2',id,email)
   }else{
    check(manager)
    if(op==='rename'){
     check(owner&&validName(name))
     await rows('UPDATE bimchat_archive.companies SET name=$1 WHERE id=$2',name.trim(),id)
    }else if(op==='link'||op==='unlink'){
     check(owner&&Number.isSafeInteger(project)&&project>0)
     await rows('SELECT pg_advisory_xact_lock(193729,$1)',project)
     const p=await load(db,project)
     check(p.members.some(u=>u.email===email&&u.admin))
     if(op==='link'){
      const legacy=await rows('SELECT org_id FROM bimchat_archive.project_org WHERE project_id=$1',project)
      check(!legacy.length||legacy[0].org_id===id,'Project already belongs to another organization',409)
      await rows('INSERT INTO bimchat_archive.company_projects(project_id,company) VALUES($1,$2)',project,id)
     }else{
      check((await rows('DELETE FROM bimchat_archive.company_projects WHERE project_id=$1 AND company=$2 RETURNING project_id',project,id)).length===1)
     }
    }else{
     check(target!==email&&target!==c.owner_email&&typeof cmd.email==='string'&&target.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(target))
     check(owner||person?.role!=='Manager')
     if(op==='remove'){
      check(person)
      await rows('DELETE FROM bimchat_archive.company_people WHERE company=$1 AND email=$2',id,target)
     }else{
      check(['Manager','Member','Guest'].includes(role)&&(owner||role!=='Manager'))
      if(op==='invite'){
       check(!person,'User already listed',409)
       await rows("INSERT INTO bimchat_archive.company_people(company,email,role,expires) VALUES($1,$2,$3,now()+interval '7 days')",id,target,role)
      }else{
       check(op==='role'&&person?.accepted&&(person.role!=='Guest'||person.active))
       await rows("UPDATE bimchat_archive.company_people SET role=$1,expires=CASE WHEN $1='Guest' AND role<>'Guest' THEN now()+interval '7 days' ELSE expires END WHERE company=$2 AND email=$3",role,id,target)
      }
     }
    }
   }
   check(c.revision===revision,'Company changed. Refresh and try again.',409)
   await rows('UPDATE bimchat_archive.companies SET revision=revision+1 WHERE id=$1',id)
  }
 }
 const companies=await rows(`SELECT c.id,c.name,c.revision,c.owner_email,
 CASE WHEN c.owner_email=$1 THEN 'Owner' ELSE p.role END AS role,
 c.owner_email<>$1 AND NOT p.accepted AS pending,p.expires
 FROM bimchat_archive.companies c LEFT JOIN bimchat_archive.company_people p ON c.id=p.company AND p.email=$1
 WHERE c.owner_email=$1 OR (p.accepted AND p.role<>'Guest') OR p.expires>now() ORDER BY c.name,c.id`,email)
 for(const c of companies){
  if(c.pending)continue
  if(['Owner','Manager'].includes(c.role))c.people=await rows('SELECT email,role,accepted,expires,expires<=now() AND (NOT accepted OR role=\'Guest\') AS expired FROM bimchat_archive.company_people WHERE company=$1 ORDER BY email',c.id)
  c.projects=(await rows('SELECT cp.project_id FROM bimchat_archive.company_projects cp JOIN project_members m ON cp.project_id=m.project_id WHERE cp.company=$1 AND lower(m.user_email)=$2',c.id,email)).map(x=>x.project_id)
 }
 return companies
}
async function projectData(db,email,id,load){
 check(Number.isSafeInteger(id)&&id>0)
 const p=await load(db,id)
 const me=p.members.find(x=>x.email===email)
 check(me)
 const rows=async(sql,...args)=>(await db.query(sql,args)).rows
 const filter=await require('./gate.cjs').guard(db,{route:{path:'/tasks/:projectName'},method:'GET',params:{projectName:p.name},user:{email}})
 const tasks=filter(await rows('SELECT id,file_id,description,assignee,status,created_at FROM tasks WHERE project_name=$1 ORDER BY created_at DESC',p.name))
 const mine=tasks.filter(t=>norm(t.assignee)===email)
 const schedule=allowed(p,email,'@root','view')?(await rows("SELECT config->'schedule' AS plan FROM bimchat_archive.project_controls WHERE project_id=$1",id))[0]?.plan||[]:[]
 const dates=new Map()
 for(const x of schedule)if(x.task&&x.end&&(!dates.has(x.task)||x.end<dates.get(x.task)))dates.set(x.task,x.end)
 const events=[],reviews=[]
 const can=(folder,right)=>p.folders.some(f=>f.id===folder)&&allowed(p,email,folder,right)
 for(const {data:d} of await rows("SELECT data - 'marks' - 'publications' - 'links' - 'issues' AS data FROM bimchat_archive.documents WHERE project_id=$1",id)){
  if(!can(d.folder,'view'))continue
  if(['Ready for review','In review'].includes(d.status))reviews.push({code:d.code,title:d.title,due:d.due,status:d.status,mine:norm(d.reviewer)===email&&can(d.folder,'review')})
  for(const h of d.history||[]){
   if(!h.at||!h.action)continue
   const comment=/^(mark|reply|resolve|flag|share|progress|close|verify|task|createTask) ·/.test(h.action)
   if(comment&&!can(d.folder,'download'))continue
   events.push({key:digest([id,d.id,h.at,h.action,h.email]),at:h.at,title:d.code+' · '+h.action,kind:comment?'Comment':'Document',tab:'documentation',own:norm(h.email)===email})
  }
 }
 const visible=new Map(tasks.map(t=>[t.id,t]))
 if(tasks.length){
  const notes=await rows('SELECT id,task_id,type,created_by,created_at FROM notifications WHERE project_name=$1 AND task_id=ANY($2::text[]) ORDER BY created_at DESC LIMIT 250',p.name,[...visible.keys()])
  for(const n of notes){
   const t=visible.get(n.task_id)
   if(!t)continue
   events.push({key:String(n.id),at:n.created_at,title:(n.type==='NewComment'?'Comment · ':'Task · ')+t.description,kind:n.type==='NewComment'?'Comment':'Task',tab:'tasks',task:t.id,own:norm(n.created_by)===email})
  }
 }
 const date=new Date().toISOString().slice(0,10)
 for(const t of mine){
  const due=dates.get(t.id)
  if(due&&due<=date&&t.status!=='Closed')events.push({key:digest([id,'due',t.id,due]),at:due+'T00:00:00Z',title:(due<date?'Overdue · ':'Due today · ')+t.description,kind:'Deadline',tab:'tasks',task:t.id,own:false})
 }
 events.sort((a,b)=>Date.parse(b.at)-Date.parse(a.at))
 const recent=events.slice(0,250)
 const reads=new Set((await rows('SELECT notification_id FROM bimchat_archive.notification_reads WHERE email=$1 AND notification_id=ANY($2::text[])',email,recent.map(e=>e.key))).map(r=>r.notification_id))
 return {id,name:p.name,admin:me.admin,total:tasks.length,closed:tasks.filter(t=>t.status==='Closed').length,
 tasks:mine.map(t=>({id:t.id,title:t.description,status:t.status,due:dates.get(t.id)||''})),reviews,
 events:recent.map(e=>({...e,read:e.own||reads.has(e.key)}))}
}
function mount({app,pool,auth,load}){
 const handle=async(req,res)=>{
  let db
  try{
   const email=norm(req.user.email),cmd=req.method==='POST'?req.body:null
   check(email&&(!cmd||typeof cmd==='object'))
   db=await pool.connect()
   await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ')
   let result
   if(cmd){
    const pilot=await db.query("SELECT 1 FROM projects p JOIN project_members m ON m.project_id=p.id WHERE p.id=6 AND p.name='TEST-AED10' AND lower(m.user_email)=$1",[email])
    check(pilot.rows.length===1&&(req.route.path==='/workspace/companies'?(!['link','unlink'].includes(cmd.op)||cmd.project===6):Number(req.params.id)===6),'Writes are limited to TEST-AED10')
   }
   if(req.route.path==='/workspace/companies')result=await directory(db,email,cmd,load)
   else{
    result=await projectData(db,email,Number(req.params.id),load)
    if(cmd){
     check(cmd.op==='read'&&Array.isArray(cmd.keys)&&cmd.keys.length>0&&cmd.keys.length<=250)
     const events=new Map(result.events.map(x=>[x.key,x]))
     for(const key of cmd.keys){check(events.has(key));events.get(key).read=true}
     await db.query('INSERT INTO bimchat_archive.notification_reads(email,notification_id) SELECT $1,unnest($2::text[]) ON CONFLICT DO NOTHING',[email,cmd.keys])
    }
   }
   await db.query('COMMIT')
   res.json(result)
  }catch(e){
   if(db)await db.query('ROLLBACK').catch(()=>{})
   res.status(e.status||409).json({error:e.status?e.message:'Workspace unavailable. Refresh and try again.'})
  }finally{db?.release()}
 }
 for(const path of ['/workspace/companies','/workspace/projects/:id']){
  app.get(path,auth,handle)
  app.post(path,auth,handle)
 }
}
module.exports={mount}
