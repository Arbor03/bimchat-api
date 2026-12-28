'use strict'
const {randomUUID,createHash}=require('node:crypto')
const {pathKey}=require('./sync-policy.cjs')
const {ordinary}=require('../scoped-api-v11/scope.cjs')
const root='Drive Documents',lower=pathKey(root)
const parent=p=>p.slice(0,p.lastIndexOf('/')),tail=p=>p.split('/').pop()
const inside=(base,p)=>p===base||p.startsWith(base+'/')
function need(b,code='LIBRARY_CONFLICT',status=409){if(!b)throw Object.assign(Error(code),{code,status})}
const sha=b=>createHash('sha256').update(b).digest('hex')
const safe=p=>{
 need(typeof p==='string'&&p.length<=168&&p.normalize('NFC')===p&&inside(root,p)&&!p.includes('\\')&&!p.split('/').some(n=>/^\.|^revit_temp$|_backup$|\.(rvt|rfa|rte|rft|dwg|ifc|ifczip|dgn|nwd|nwc|3dm|skp|pln|pla|frag|slog|dat|rws|log|tmp|bak|lock)$/i.test(n)),'PROTECTED_PATH',400)
 try{return pathKey(p)}catch{need(false,'INVALID_PATH',400)}
}
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(x)
async function eligible(c,s){
 if(s.project!==6||s.role!=='BIM Manager')return false
 const rows=(await c.query('SELECT p.name,m.user_email FROM projects p JOIN project_members m ON m.project_id=p.id WHERE p.id=$1',[s.project])).rows
 return rows.length===1&&rows[0].name==='TEST-AED10'&&rows[0].user_email===s.email
}
const meta=async(c,id)=>(await c.query('SELECT data FROM bimchat_archive.drive_library WHERE project_id=$1',[id])).rows[0]?.data||{revision:0,items:[],receipts:{}}
function publicState(lib){
 return {root,revision:lib.revision,items:lib.items.map(({id,path,folder,trash,versions=[]})=>({id,path,folder,trash,versions:versions.map(({key,...v})=>v)}))}
}
async function attach(c,s,plan){
 if(!await eligible(c,s))return plan
 const lib=await meta(c,s.project)
 if(lib.revision)plan.library=publicState(lib)
 return plan
}
function mount({app,auth,pool,store,locked,save,route}){
 const url='/archive/projects/:projectId/library'
 const run=req=>locked(pool,req.params.projectId,req.user.email,async(c,s)=>{
  need(await eligible(c,s),'LIBRARY_DISABLED',403)
  const lib=await meta(c,s.project)
  if(req.method==='GET')return publicState(lib)
  const b=req.body,{op,id,requestId}=b
  need(uuid(requestId),'REQUEST_ID_REQUIRED',400)
  const signature=sha(JSON.stringify(b))
  if(lib.receipts[requestId]){
   need(signature===lib.receipts[requestId],'REQUEST_REUSED')
   return {...publicState(lib),replayed:true}
  }
  need(b.revision===lib.revision,'STALE_LIBRARY')
  const all=lib.items,active=()=>all.filter(x=>!x.trash)
  const at=p=>active().find(x=>safe(x.path)===safe(p))
  const item=all.find(x=>x.id===id)
  const live=s.files.filter(f=>inside(lower,pathKey(f.relative_path)))
  const dirs=s.folders.filter(f=>inside(lower,pathKey(f.path)))
  need(dirs.every(f=>s.policy.folderPolicy(f.id)==='optional'&&all.some(x=>!x.trash&&x.folder&&x.id===f.id&&x.path===f.path)),'PROTECTED_FOLDER')
  need(live.every(f=>all.some(x=>!x.trash&&x.id===f.id&&x.path===f.relative_path&&x.versions.length===f.current_version&&x.versions.at(-1).key===f.b2_key)),'UNTRACKED_FILE')
  need(live.length+dirs.length===active().length,'CATALOG_CHANGED')
  const stamp=new Date().toISOString()
  const q=async(sql,...args)=>(await c.query(sql,args)).rows
  async function guard(x){
   await ordinary(c,s.project,x.path)
   if(!x.folder)need(!(await q('SELECT id FROM file_locks WHERE cloud_file_id=$1 FOR UPDATE',x.id)).length,'FILE_BUSY')
  }
  function destination(p){
   safe(p);need(!at(p),'NAME_EXISTS')
   need(p===root||at(parent(p))?.folder&&at(parent(p)).path===parent(p),'FOLDER_REQUIRED')
   need(!s.state.retired_paths.some(old=>inside(old,safe(p))),'RETIRED_PATH')
  }
  function addFolder(path,id=randomUUID()){
   s.folders.push({id,path,name:tail(path),restricted:false,grants:[]})
   return {id,path,folder:true}
  }
  async function write(path,bytes,x){
   need(/\.(txt|csv|json|xlsx?|docx?|pptx?|pdf|png|jpe?g|zip|xml|bcfzip|bcf|md|rtf|odt|ods)$/i.test(path),'DOCUMENT_FORMAT_REQUIRED',400)
   need(bytes.length<=24*1024*1024,'FILE_TOO_LARGE',413)
   const hash=sha(bytes)
   if(x?.versions.at(-1).hash===hash)return
   const key='drive-library/'+s.project+'/'+randomUUID()
   await store.put(key,bytes)
   if(x){
    const old=x.versions.at(-1)
    await q('INSERT INTO file_versions(cloud_file_id,version,b2_key,file_size,uploaded_by,uploaded_at) VALUES($1,$2,$3,$4,$5,$6)',x.id,x.versions.length,old.key,old.size,old.by,old.at)
    await q('UPDATE cloud_files SET current_version=current_version+1,b2_key=$1,file_size=$2,uploaded_by=$3,last_modified=now() WHERE id=$4',key,bytes.length,s.email,x.id)
   }else{
    const [row]=await q('INSERT INTO cloud_files(project_id,file_name,relative_path,b2_key,file_size,current_version,uploaded_by) VALUES($1,$2,$3,$4,$5,1,$6) RETURNING id',s.project,tail(path),path,key,bytes.length,s.email)
    x={id:row.id,path,folder:false,versions:[]};all.push(x)
   }
   x.versions.push({key,hash,at:stamp,by:s.email,size:bytes.length})
  }
  async function read(v){
   need(v,'VERSION_UNAVAILABLE')
   const data=Buffer.from(await store.read(v.key))
   need(sha(data)===v.hash,'VERSION_HASH_MISMATCH')
   return data
  }
  if(op==='start'){
   need(!lib.revision);destination(root);await ordinary(c,s.project,root);all.push(addFolder(root))
  }else if(op==='folder'||op==='upload'){
   const path=b.path;safe(path);need(path!==root)
   need(op!=='folder'||id==null)
   await ordinary(c,s.project,path)
   if(id!=null){
    need(op==='upload'&&item&&!item.trash&&!item.folder&&item.path===path&&b.base===item.versions.at(-1).hash,'VERSION_CHANGED')
    await guard(item)
   }else destination(path)
   if(op==='folder')all.push(addFolder(path))
   else{
    need(typeof b.bytes==='string'&&b.bytes.length<=33554432,'FILE_TOO_LARGE',413)
    const bytes=Buffer.from(b.bytes,'base64')
    need(bytes.toString('base64')===b.bytes,'INVALID_FILE',400)
    await write(path,bytes,item)
   }
  }else{
   need(item&&item.path!==root,'ITEM_UNAVAILABLE',404)
   const from=item.path
   safe(from)
   const restoring=op==='restore'
   need(restoring?item.trash?.root===id:!item.trash,'STATE_CHANGED')
   const group=all.filter(x=>restoring?x.trash?.token===item.trash.token:!x.trash&&inside(from,x.path)).sort((a,b)=>a.path.length-b.path.length)
   for(const x of group)await guard(x)
   if(op==='version'){
    need(!item.folder&&Number.isInteger(b.version)&&b.version>0&&b.version<item.versions.length)
    await write(from,await read(item.versions[b.version-1]),item)
   }else if(op==='trash'){
    for(const x of group){
     x.trash={root:id,token:requestId,at:stamp}
     if(x.folder)s.folders.splice(s.folders.findIndex(f=>f.id===x.id),1)
     else need((await q('UPDATE cloud_files SET project_id=NULL WHERE id=$1 AND project_id=$2 RETURNING id',x.id,s.project)).length)
    }
   }else{
    need(['move','rename','copy','restore'].includes(op),'INVALID_ACTION',400)
    const to=b.path||from;destination(to)
    need(!item.folder||restoring||!inside(safe(from),safe(to)),'NESTED_DESTINATION')
    if(!item.folder)need(tail(from).split('.').pop().toLowerCase()===tail(to).split('.').pop().toLowerCase(),'KEEP_EXTENSION')
    for(const x of group){
     const path=to+x.path.slice(from.length)
     destination(path);await ordinary(c,s.project,path)
     if(op==='copy'){
      if(x.folder)all.push(addFolder(path))
      else await write(path,await read(x.versions.at(-1)))
     }else{
      if(x.folder){
       if(restoring)addFolder(path,x.id)
       else Object.assign(s.folders.find(f=>f.id===x.id),{name:tail(path),path})
      }else need((await q('UPDATE cloud_files SET file_name=$1,relative_path=$2,project_id=$3 WHERE id=$4 AND project_id IS NOT DISTINCT FROM $5 RETURNING id',tail(path),path,s.project,x.id,restoring?null:s.project)).length)
      x.path=path;delete x.trash
     }
    }
   }
  }
  lib.revision++
  lib.receipts[requestId]=signature
  if(Object.keys(lib.receipts).length>500)delete lib.receipts[Object.keys(lib.receipts)[0]]
  await q('INSERT INTO bimchat_archive.drive_library(project_id,data) VALUES($1,$2) ON CONFLICT(project_id) DO UPDATE SET data=excluded.data',s.project,lib)
  await save(c,s,'library-'+op,null)

  return publicState(lib)
 })
 app.get(url,auth,route(run));app.post(url,auth,route(run))
}
module.exports={mount,attach,eligible}
