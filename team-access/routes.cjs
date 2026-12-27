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
module.exports={mount,run,transact,load}
