'use strict'
const {Worker}=require('node:worker_threads')
const {transaction}=require('../scoped-api-v11/coordinator.cjs')
function compute(files,pairs){
 return new Promise((resolve,reject)=>{
  const w=new Worker(require.resolve('./issue-worker.mjs'),{workerData:{files,pairs},resourceLimits:{maxOldGenerationSizeMb:384}})
  const timer=setTimeout(()=>w.terminate(),90000)
  w.once('message',resolve)
  w.once('error',reject)
  w.once('exit',()=>{clearTimeout(timer);reject(Error('IFC check interrupted'))})
 })
}
function record(issue,versions,volume){
 const prev=issue.geometry||{versions:issue.pair.map(x=>x.version),status:'Present',volume:issue.volume}
 if(versions.some((v,i)=>v<prev.versions[i])||versions.every((v,i)=>v===prev.versions[i]))return false
 const status=volume==null?'Unverified':volume===0?'Resolved':
   prev.status==='Resolved'||prev.lastKnown==='Resolved'?'Reappeared':'Present'
 const lastKnown=status==='Unverified'?prev.lastKnown||prev.status:status
 const at=new Date().toISOString()
 const review=!!(issue.accepted||issue.management==='Closed')&&(prev.review||status==='Unverified'||status==='Reappeared'||(status==='Present'&&Math.abs(volume-(issue.approvedVolume??issue.volume))>Math.max(.001,(issue.approvedVolume??issue.volume)*.01)))
 const geometry={at,status,volume,versions,lastKnown,review}
 issue.geometry=geometry
 issue.history.push({at,by:'BIM Link',action:status,geometry,note:issue.pair.map((x,i)=>'#'+x.file+' v'+versions[i]).join(' × ')+(volume==null?' · Check element identity or geometry':' · '+volume.toFixed(2)+' cm³')})
 issue.revision++
 return true
}
async function sweep(db,read,commit){
 const list=(await db.query('SELECT project_id,data FROM bimchat_archive.clash_issues')).rows
 const batches=new Map()
 for(const {project_id:project,data:i} of list){
  const old=i.geometry?.versions||i.pair.map(p=>p.version)
  const ids=i.pair.map(p=>p.file)
  const versions=(await db.query(`SELECT v.file_id,v.version,v.ifc_key FROM viewer_versions v JOIN revit_files f ON f.id=v.file_id
   WHERE f.project_id=$1 AND ((v.file_id=$2 AND v.version>=$3) OR (v.file_id=$4 AND v.version>=$5))
   ORDER BY v.published_at,v.version,v.file_id`,[project,ids[0],old[0],ids[1],old[1]])).rows
  const cursor=ids.map((id,j)=>versions.find(v=>v.file_id===id&&v.version===old[j]))
  if(!cursor.every(Boolean))continue
  for(const v of versions){
   const j=ids.indexOf(v.file_id)
   if(v.version<=cursor[j].version)continue
   cursor[j]=v
   const key=JSON.stringify([project,...cursor.map(x=>x.ifc_key)])
   if(!batches.has(key))batches.set(key,{project,files:cursor.slice(),issues:[]})
   batches.get(key).issues.push(i)
  }
 }
 for(const {project,files,issues} of [...batches.values()].sort((a,b)=>a.files.reduce((n,x)=>n+x.version,0)-b.files.reduce((n,x)=>n+x.version,0))){
  let values
  try{
   const bytes=[]
   for(const f of files){
    try{bytes.push(await read(f.ifc_key))}
    catch(e){
     if(e?.$metadata?.httpStatusCode===404||['IFC size limit','Unexpected IFC source'].includes(e.message))throw e
     // Preserve the cursor and retry in publication order after a storage outage.
     return console.warn('Clash history awaiting IFC storage')
    }
   }
   values=await compute(bytes,issues.map(i=>i.pair.map(p=>p.guid)))
  }catch{values=issues.map(()=>null)}
  await commit(async c=>{
   await c.query('SELECT pg_advisory_xact_lock(193729,$1)',[project])
   for(const [index,item] of issues.entries()){
    const row=(await c.query('SELECT data FROM bimchat_archive.clash_issues WHERE project_id=$1 AND issue_key=$2 FOR UPDATE',[project,item.key])).rows[0]
    if(!row||row.data.id!==item.id||!record(row.data,files.map(f=>f.version),values[index]))continue
    await c.query('UPDATE bimchat_archive.clash_issues SET data=$3,updated_at=now() WHERE project_id=$1 AND issue_key=$2',[project,item.key,row.data])
   }
  })
 }
}
function start(pool,read){
 let running=false,again=false
 async function kick(){
  if(running){again=true;return}
  running=true
  try{do{again=false;await sweep(pool,read,f=>transaction(pool,f))}while(again)}
  catch{console.warn('Clash register refresh pending')}
  finally{running=false}
 }
 setInterval(kick,300000).unref()
 kick()
 return kick
}
module.exports={start,sweep,record,compute}
