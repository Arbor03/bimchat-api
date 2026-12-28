'use strict'
const {check,allowed,norm}=require('./policy.cjs')
const {load}=require('./routes.cjs')
const num=x=>{check(/^[1-9]\d*$/.test(String(x))&&Number.isSafeInteger(+x));return +x}
const clean=(item,keys)=>Object.fromEntries(Object.entries(item).filter(([key])=>!keys.includes(key)))
const safeFile=x=>clean(x,['file_path','revit_project_guid','ifc_r2_key','frag_r2_key','b2_key','download_url','frag_error'])
const actions={view:1,review:2,edit:3,manage:4}
const roles={Viewer:1,Reviewer:2,Contributor:3,'Team Lead':4}
function safePath(path){
 check(typeof path==='string')
 const parts=path.replace(/\\/g,'/').normalize('NFC').split('/')
 check(parts.every(x=>x&&!/[. ]$|[:\x00-\x1f]/.test(x)))
 return parts
}
async function guard(db,req){
 const route=req.route.path,method=req.method==='HEAD'?'GET':req.method
 const email=norm(req.user.email),b=req.body||{},v=req.params||{},query=req.query||{}
 const rows=async(sql,...args)=>(await db.query(sql,args)).rows
 const one=async(...args)=>{const result=await rows(...args);check(result.length===1,'Unavailable',404);return result[0]}
 const pass=x=>x
 check(email&&typeof route==='string')
 if(route==='/workspace/companies'||route==='/workspace/projects/:id'||route==='/invitations'||route==='/invitations/:project/:invite'||route.startsWith('/projects/:id/team-access')||route.startsWith('/auth/')||route==='/archive/devices/register')return pass
 if(route.startsWith('/drive/ownership/')||route==='/drive/catalog/wait')return pass
 if(route==='/projects'){
  if(method==='POST'){
   if((await rows('SELECT 1 FROM bimchat_archive.org_owners LIMIT 1')).length)await one('SELECT DISTINCT lower(email) FROM bimchat_archive.org_owners WHERE lower(email)=$1',email)
   return pass
  }
  const ids=new Set((await rows('SELECT project_id FROM project_members WHERE lower(user_email)=$1',email)).map(r=>r.project_id))
  return list=>list.filter(p=>ids.has(p.id)).map(p=>clean(p,['task_count']))
 }
 if(route==='/attachments/upload'&&!req.attachmentParsed)return pass
 let pid,model,cloud,conv,task,msg,attachment,folder,paths
 const byName=async name=>(await one('SELECT id FROM projects WHERE name=$1',name)).id
 const getTask=id=>one('SELECT * FROM tasks WHERE id=$1',id)
 const getMessage=id=>one('SELECT * FROM messages WHERE id=$1',id)
 const getConv=id=>one('SELECT * FROM conversations WHERE id=$1',num(id))
 if(route.startsWith('/attachments/')){
  if(route==='/attachments/upload')attachment=b
  else if(v.id)attachment=await one('SELECT * FROM attachments WHERE id=$1',v.id)
  else attachment={task_id:v.taskId,message_id:v.messageId,comment_id:v.commentId}
  const {message_id,task_id,comment_id}=attachment
  check([message_id,task_id,comment_id].filter(Boolean).length===1)
  if(message_id)msg=await getMessage(message_id)
  else task=await getTask(task_id||(await one('SELECT task_id FROM comments WHERE id=$1',comment_id)).task_id)
 }else if(route==='/tasks/from-message')msg=await getMessage(b.message_id)
 else if(route==='/tasks/:id'||route.startsWith('/comments'))task=await getTask(v.id||v.taskId||b.task_id)
 else if(route.startsWith('/conversations/:id'))conv=await getConv(v.id)
 else if(route==='/conversations')pid=num(method==='GET'?query.project_id:b.project_id)
 else if(route==='/drive/files/:projectId'||route.startsWith('/archive/projects/')||route.startsWith('/archive/drive/projects/'))pid=num(v.projectId)
 else if(route==='/drive/files/upload-url'||route==='/drive/files/confirm-upload'){
  pid=num(b.projectId);paths=[b.relativePath]
  check(safePath(b.relativePath).at(-1)===b.fileName)
  if(route.endsWith('confirm-upload'))check(b.b2Key==='project-'+pid+'/'+b.relativePath||(b.confirmProtocol===2&&String(b.b2Key).startsWith('direct-upload/')&&process.env.BIMCHAT_PRODUCT_OWNERSHIP==='1'))
 }else if(route.startsWith('/drive/sync-batches/')){
  if(route.endsWith('/begin')){pid=num(b.projectId);paths=[b.centralPath,...b.files.map(f=>f.path)]}
  else{
   const batch=await one('SELECT project_id,central_path,manifest FROM bimchat_direct_ownership.sync_batches WHERE id=$1 AND lower(email)=$2',b.batchId,email)
   pid=batch.project_id;paths=[batch.central_path,...batch.manifest.map(f=>f.path)]
  }
 }else if(route.startsWith('/drive/files/:fileId')){
  cloud=await one('SELECT project_id,relative_path FROM cloud_files WHERE id=$1',num(v.fileId));pid=cloud.project_id
 }else if(route.startsWith('/projects/by-file')){
  model=await one('SELECT * FROM revit_files WHERE revit_project_guid=$1',v.guid||query.guid)
  pid=model.project_id
 }else if(route.startsWith('/projects/:id'))pid=num(v.id)
 else if(route==='/folders/:id'){
  folder=await one('SELECT * FROM project_folders WHERE id=$1',num(v.id));pid=folder.project_id
 }else if(route.startsWith('/revit-panel/')||route.startsWith('/web-export/')||route.startsWith('/element-mapping/')||route.startsWith('/revit-files/')){
  model=await one('SELECT * FROM revit_files WHERE id=$1',num(v.fileId||v.id));pid=model.project_id
 }else if(v.projectName||route==='/tasks'||route==='/messages')pid=await byName(v.projectName||b.project_name)
 else check(false,'Unsupported scoped operation',403)
 if(msg?.conversation_id)conv=await getConv(msg.conversation_id)
 if(conv)pid=conv.project_id
 else if(task||msg)pid=await byName((task||msg).project_name)
 const p=await load(db,num(pid))
 const person=who=>p.members.find(m=>m.email===norm(who))
 const me=person(email);check(me)
 const tree=(await rows('SELECT folders FROM bimchat_archive.projects WHERE project_id=$1',pid))[0]?.folders||[]
 const folders=await rows('SELECT id,parent_id,name FROM project_folders WHERE project_id=$1',pid)
 const models=await rows('SELECT id,folder_id FROM revit_files WHERE project_id=$1',pid)
 const key=path=>path===''?'@root':tree.find(f=>f.path===path)?.id
 const mapped=new Map()
 for(const f of folders){
  let cursor=f,chain=[],seen=new Set()
  while(cursor){
   check(!seen.has(cursor.id)&&!/[\\/]/.test(cursor.name));seen.add(cursor.id);chain.unshift(cursor.name)
   if(cursor.parent_id==null)break
   cursor=folders.find(x=>x.id===cursor.parent_id);check(cursor)
  }
  mapped.set(f.id,key(chain.join('/').normalize('NFC')))
 }
 function right(who,id,action){
  const u=person(who)
  if(!u)return false
  if(u.admin)return true
  if(id==='project')return (roles[u.role]||0)>=(actions[action]||99)
  return !!id&&allowed(p,u.email,id,action)
 }
 const scope=id=>id==null?'project':(models.find(m=>m.id===Number(id))?.folder_id==null?'@root':mapped.get(models.find(m=>m.id===Number(id)).folder_id))
 const can=(id,a='view',who=email)=> (id==null||models.some(m=>m.id===Number(id)))&&right(who,scope(id),a)
 function disk(path,a){
  const parts=safePath(path);parts.pop();if(/_backup$/i.test(parts.at(-1)||'')&&!key(parts.join('/')))parts.pop()
  return right(email,key(parts.join('/')),a)
 }
 const forChat=(c,a='view',who=email)=>c.level==='model'?c.file_id!=null&&can(c.file_id,a,who):c.level==='folder'?right(who,mapped.get(c.folder_id),a):c.level==='project'&&right(who,'project',a)
 const checkAssignee=(id,who)=>check(!who||can(id,'view',who))
 const hasChat=async id=>one('SELECT user_email FROM conversation_members WHERE conversation_id=$1 AND lower(user_email)=$2',id,email)
 const projectAdmin=()=>check(me.admin)
 const taskAction=(t,op)=>{
  check(t.project_name===p.name&&can(t.file_id))
  if(op==='comment')check(can(t.file_id,'review'))
  if(op==='taskDelete')check(can(t.file_id,'manage')||(can(t.file_id,'edit')&&norm(t.created_by)===email))
  if(op==='taskChange'){
   check(can(t.file_id,'manage')||(can(t.file_id,'edit')&&[norm(t.assignee),norm(t.created_by)].includes(email)))
   if(b.assignee&&norm(b.assignee)!==norm(t.assignee))check(can(t.file_id,'manage')&&can(t.file_id,'view',b.assignee))
  }
 }
 const managed=path=>pid===6&&/^drive documents(?:[\\/]|$)/i.test(String(path).normalize('NFC'))
 if(cloud&&method!=='GET')check(!managed(cloud.relative_path))
 if(paths&&method!=='GET')check(!paths.some(managed))
 if(paths){for(const path of paths)check(disk(path,'edit'));return pass}
 if(cloud){
  const action=method==='DELETE'?'manage':route.endsWith('download-url')?'download':method==='GET'?'view':'edit'
  check(disk(cloud.relative_path,action))
  return route.endsWith('/versions')?list=>list.map(safeFile):pass
 }
 if(route==='/drive/files/:projectId'){req.teamDownload=path=>disk(path,'download');return list=>list.filter(f=>disk(f.relative_path,'download')).map(f=>clean(f,['b2_key']))}
 if(route.startsWith('/archive/')){
  if(me.admin)return pass; if(route.endsWith('/plan'))return x=>({...x,retiredPaths:[],preferences:[],folders:x.folders.filter(f=>right(email,f.id,'view')),files:x.files.filter(f=>disk(f.path,'download')).map(f=>({...f,canWrite:f.canWrite&&disk(f.path,'edit')}))})
  if(route.endsWith('acknowledge'))return pass
  if(method==='GET')return x=>({...x,folders:x.folders.filter(f=>right(email,f.id,'view'))})
  if(route.endsWith('sync-preferences'))check(right(email,v.folderId,'download'))
  else projectAdmin()
  return pass
 }
 if(route==='/projects/:id'&&method==='GET')return x=>({...x,files:x.files.filter(f=>can(f.id)).map(safeFile)})
 if(route==='/projects/:id/folders'&&method==='GET')return list=>list.filter(f=>right(email,mapped.get(f.id),'view')).map(f=>({...f,parent_id:right(email,mapped.get(f.parent_id),'view')?f.parent_id:null}))
 if(route.startsWith('/projects/by-file')){check(can(model.id),'Unavailable',404);return x=>{check(x.file_id===model.id);return x}}
 if(route==='/projects/:id/link-file'&&b.revit_project_guid){
  const existing=await rows('SELECT project_id FROM revit_files WHERE revit_project_guid=$1',b.revit_project_guid)
  check(existing.every(r=>r.project_id===pid))
 }
 if(route.startsWith('/projects/')||folder||route.startsWith('/revit-files/')){projectAdmin();return pass}
 if(model){
  const id=model.id
  check(can(id))
  if(route.startsWith('/web-export/')&&method==='POST')check(can(id,'publish'))
  if(route.startsWith('/revit-panel/')){
   const op=b.op
   if(method==='POST'&&op!=='history'){
    if(op==='taskCreate'){
     check(can(id,'edit'));checkAssignee(id,b.assignee)
     if(b.sourceId){const source=await getMessage(b.sourceId);check(!source.file_id||source.file_id===id)}
    }else{
     const t=await getTask(b.id);check(t.file_id===id);taskAction(t,op)
    }
   }
   if(method==='GET'||op==='history')return data=>({...data,
    ...(data.members?{members:data.members.filter(m=>can(id,'view',m.email))}:{}),
    messages:data.messages.filter(m=>!m.access_file_id||can(m.access_file_id)).map(m=>clean(m,['access_file_id']))})
  }
  return pass
 }
 if(task){
  taskAction(task,route==='/comments'?'comment':method==='PUT'?'taskChange':method==='DELETE'&&!attachment?'taskDelete':'view')
  if(route==='/comments'){b.author=email;b.project_name=p.name}
 }
 if(conv){
  await hasChat(conv.id);check(forChat(conv))
  if(method!=='GET'&&method!=='DELETE')check(forChat(conv,'review'))
  if(route.endsWith('/members'))check(forChat(conv,'manage')&&forChat(conv,'view',b.user_email))
  if(v.email&&norm(v.email)!==email)check(forChat(conv,'manage'))
  if(method==='POST'&&route.endsWith('/messages')&&b.file_id!=null){
   check(can(b.file_id,'review'))
   if(conv.level==='model')check(num(b.file_id)===conv.file_id)
  }
  if(route.endsWith('/messages')&&method==='GET')return list=>list.filter(m=>can(m.file_id))
 }
 if(msg){
  check(msg.project_name===p.name&&can(msg.file_id))
  if(!conv)check(!msg.receiver||[norm(msg.sender),norm(msg.receiver)].includes(email))
  if(route==='/tasks/from-message'){check(can(msg.file_id,'edit'));checkAssignee(msg.file_id,b.assignee)}
 }
 if(attachment){
  const id=task?task.file_id:msg.file_id??conv?.file_id
  if(method==='POST')check(can(id,'review'))
  if(method==='GET'&&v.id)check(can(id,'download'))
  const strip=a=>clean(a,['file_url','public_id','cloudinary_public_id'])
  if(method==='GET'&&!route.endsWith('/content'))return x=>Array.isArray(x)?x.map(strip):strip(x)
  return pass
 }
 if(task||msg||conv)return pass
 if(route==='/tasks'){
  check(can(b.file_id,'edit'));checkAssignee(b.file_id,b.assignee);b.created_by=email;return pass
 }
 if(route==='/tasks/:projectName')return list=>list.filter(t=>can(t.file_id))
 if(route==='/users/:projectName')return list=>list.filter(u=>person(u.email))
 if(route==='/notifications/:projectName'||route==='/notifications/read/:projectName'){
  const ids=new Set((await rows('SELECT id,file_id FROM tasks WHERE project_name=$1',p.name)).filter(t=>can(t.file_id)).map(t=>t.id))
  if(method==='PUT'){req.visibleTaskIds=[...ids];return pass}
  return list=>list.filter(n=>ids.has(n.task_id))
 }
 if(route==='/conversations'){
  if(method==='GET')return list=>list.filter(c=>forChat(c))
  const c={level:b.level||'project',file_id:b.file_id==null?null:num(b.file_id),folder_id:b.folder_id==null?null:num(b.folder_id)}
  check(forChat(c,'review')&&Array.isArray(b.members)&&b.members.every(u=>forChat(c,'view',u)))
  return pass
 }
 if(route==='/messages'){
  check(can(b.file_id,'review')&&(!b.receiver||can(b.file_id,'view',b.receiver)));return pass
 }
 if(route.startsWith('/messages/'))return list=>list.filter(m=>!m.conversation_id&&can(m.file_id)&&(!m.receiver||[norm(m.sender),norm(m.receiver)].includes(email)))
 check(false)
}
async function middleware(db,req,res,next){
 try{
  const filter=await guard(db,req)
  const send=res.json.bind(res)
  res.set('Cache-Control','no-store')
  res.json=value=>{
   if(res.statusCode>=400)return send({error:'Request unavailable'})
   try{return send(filter(value))}catch{res.status(403);return send({error:'Access denied'})}
  }
  return next()
 }catch(e){return res.status(e.status===404?404:e.status===403?403:503).json({error:'Resource unavailable'})}
}
module.exports={guard,middleware}
