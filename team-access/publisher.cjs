'use strict'
const {check}=require('./policy.cjs')
const {randomUUID,createHash}=require('node:crypto')
const hash=data=>createHash('sha256').update(data).digest('hex')
const key=(id,sum)=>'documentation-v1/'+id+'/'+sum
const valid=(s,n)=>typeof s==='string'&&s.trim()===s&&s.length>0&&s.length<=n&&!/[\x00-\x1f]/.test(s)
const formats={pdf:'%PDF-',dwg:'AC10',png:'\x89PNG\r\n\x1a\n',pcp:''}
async function publish({db,id,email,can,rows,cmd,store,event}){
 const {model,sheets}=cmd
 check(Number.isSafeInteger(model)&&model>0&&Array.isArray(sheets)&&sheets.length>0&&sheets.length<=100)
 const modelRow=(await db.query('SELECT project_id,folder_id FROM revit_files WHERE id=$1',[model])).rows[0]
 check(modelRow&&modelRow.project_id===id)
 await require('./gate.cjs').guard(db,{method:'POST',route:{path:'/web-export/:fileId/publish'},user:{email},params:{fileId:model}})
 let folder='@root'
 if(modelRow.folder_id!=null){
  const folders=(await db.query('SELECT id,parent_id,name FROM project_folders WHERE project_id=$1',[id])).rows
  const chain=[],seen=new Set()
  let next=modelRow.folder_id
  while(next!=null){
   const f=folders.find(x=>x.id===next)
   check(f&&!seen.has(next)&&!/[\\/]/.test(f.name));seen.add(next);chain.unshift(f.name);next=f.parent_id
  }
  const dirs=(await db.query('SELECT folders FROM bimchat_archive.projects WHERE project_id=$1',[id])).rows[0]?.folders||[]
  folder=dirs.find(f=>f.path===chain.join('/').normalize('NFC'))?.id
 }
 check(folder&&can(folder,'manage'))
 const used=new Set(),plan=[],names=new Set()
 for(const sheet of sheets){
  const {uid,code,title,stamp=''}=sheet
  check(typeof stamp==='string'&&stamp.length<=80&&!/[\x00-\x1f]/.test(stamp))
  check(valid(code,80)&&valid(title,220)&&valid(uid,128)&&/^[a-f0-9-]{32,128}$/i.test(uid))
  check(!used.has(uid)&&!names.has(code.toUpperCase()))
  used.add(uid);names.add(code.toUpperCase())
  const byUid=rows.find(r=>r.binding?.model===model&&r.binding.uid===uid)
  const byCode=rows.find(r=>r.code.toUpperCase()===code.toUpperCase())
  check(!byCode||byCode===byUid||(!byCode.binding&&!byUid))
  const r=byUid||byCode
  if(r)check(r.kind==='Sheet'&&r.folder===folder&&['Planned','In progress','Changes requested'].includes(r.status))
  const {page=null,clouds=[]}=sheet
  check(!page||Array.isArray(page)&&page.length===2&&page.every(n=>Number.isFinite(n)&&n>0&&n<100000))
  check(Array.isArray(clouds)&&clouds.length<=500&&clouds.every(c=>valid(c.uid,128)&&valid(c.label,80)&&Object.keys(c).length===2))
  plan.push({page,clouds,uid,code,title,stamp,target:r?.id||null,revision:r?.revision||0,registerCode:r?.code||code,registerTitle:r?.title||title,action:byUid?'Update':byCode?'Link':'Create'})
 }
 if(['checkPlans','bindPlans'].includes(cmd.op)){
  for(let i=0;i<plan.length;i++){
   const s=sheets[i],r=rows.find(x=>x.id===plan[i].target)
   check(r&&r.id===s.record&&r.code===s.code&&r.title===s.title&&r.kind==='Sheet')
   if(r.binding){check(r.binding.model===model&&r.binding.uid===s.uid);continue}
   check(r.status==='Planned'&&r.revision===s.revision&&!r.publications?.length)
   if(cmd.op==='bindPlans'){
    r.binding={model,uid:s.uid};r.status='In progress';r.revision++
    r.history.push(event('Created in Revit','Model '+model+' · '+r.code))
    check((await db.query("UPDATE bimchat_archive.documents SET data=$3 WHERE project_id=$1 AND id=$2 AND (data->>'revision')::int=$4 RETURNING id",[id,r.id,r,s.revision])).rows.length===1)
   }
  }
  return {linked:cmd.op==='bindPlans',count:plan.length}
 }
 const preview=hash(JSON.stringify([id,email,model,folder,plan]))
 if(cmd.op==='previewSheets')return {preview,plan}
 check(cmd.confirm===preview)
 const assets=new Map(),updates=[]
 let size=0
 for(const [i,sheet] of sheets.entries()){
  const {uid,code,title,stamp,target,page,clouds}=plan[i]
  check(Array.isArray(sheet.files)&&sheet.files.length>0&&sheet.files.length<=12)
  const entries=[],seen=new Set()
  for(const f of sheet.files){
   check(valid(f.name,230)&&!/[\\/:*?"<>|]/.test(f.name)&&!seen.has(f.name.toLowerCase()))
   seen.add(f.name.toLowerCase())
   const ext=f.name.split('.').pop().toLowerCase()
   check(Object.hasOwn(formats,ext)&&typeof f.bytes==='string')
   const body=Buffer.from(f.bytes,'base64')
   size+=body.length
   check(size<=30*1024*1024&&body.length>10&&body.toString('base64')===f.bytes&&body.toString('latin1',0,formats[ext].length)===formats[ext])
   const sum=hash(body)
   entries.push({name:f.name,size:body.length,sum,ext})
   assets.set(sum,body)
  }
  for(const ext of ['pdf','dwg'])check(entries.filter(x=>x.ext===ext).length<=1)
  check(entries.some(x=>x.ext==='pdf'||x.ext==='dwg'))
  entries.sort((a,b)=>a.name.localeCompare(b.name))
  const r=rows.find(x=>x.id===target)||{id:randomUUID(),code,title,folder,kind:'Sheet',discipline:'',pack:'',assignee:email,reviewer:'',due:'',status:'Planned',links:[],revision:0,history:[event('Created by Publisher')]}
  const prior=r.publications||[]
  const run=hash(JSON.stringify([model,uid,code,title,stamp,entries,...(page||clouds.length?[page,clouds]:[])]))
  if(prior.at(-1)?.run===run){updates.push({code:r.code,version:prior.length,unchanged:true});continue}
  const version=prior.length+1
  r.binding={model,uid}
  const pdf=entries.find(e=>e.ext==='pdf'),last=prior.at(-1)
  const active=(r.marks||[]).filter(m=>m.version===last?.version&&!m.resolved)
  check(!active.length||pdf,'Publish PDF to carry open comments',400)
  if(active.length)r.marks.push(...active.map(m=>({...m,version,sum:pdf.sum,originVersion:m.originVersion||m.version,carriedFrom:m.version,
    verify:!!m.verify||!page||!last.page||page.some((n,i)=>Math.abs(n-last.page[i])>.5)})))
  r.publications=[...prior,{version,run,page,clouds,code,title,stamp,entries,...event('Published')}]
  if(r.status==='Planned')r.status='In progress'
  r.revision++
  r.history.push(event('Published v'+version,code+' · '+entries.map(e=>e.ext.toUpperCase()).join(' / ')))
  updates.push({code:r.code,version,r,target})
 }
 const written=new Set()
 for(const {r,target} of updates){
  if(!r)continue
  for(const f of r.publications.at(-1).entries){
   if(!written.has(f.sum))await store.put(key(id,f.sum),assets.get(f.sum))
   written.add(f.sum)
  }
  if(target)await db.query('UPDATE bimchat_archive.documents SET data=$3 WHERE project_id=$1 AND id=$2',[id,r.id,r])
  else await db.query('INSERT INTO bimchat_archive.documents(project_id,id,code,data) VALUES($1,$2,$3,$4)',[id,r.id,r.code.toUpperCase(),r])
 }
 return {published:updates.map(({code,version,unchanged})=>({code,version,unchanged:!!unchanged}))}
}
async function download({db,id,can,rows,cmd,store}){
 const r=rows.find(x=>x.id===cmd.id)
 check(r&&can(r.folder,'download'))
 const f=r.publications?.find(x=>x.version===cmd.version)?.entries.find(x=>x.sum===cmd.sum&&x.name===cmd.name)
 check(f)
 if(cmd.op==='sheetPdf'){
  check(f.ext==='pdf'&&f.size<=30*1024*1024)
  const body=Buffer.from(await store.read(key(id,f.sum)))
  check(hash(body)===f.sum)
  return {pdf:body.toString('base64')}
 }
 return {url:await store.get(key(id,f.sum),f.name)}
}
module.exports={publish,download}