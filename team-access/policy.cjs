'use strict'
const {randomUUID}=require('node:crypto')
const levels=['None','View','Review','Edit','Manage']
const caps=new Map([['Viewer',1],['Reviewer',2],['Contributor',3],['Team Lead',4]])
const roles=[...caps.keys()]
const norm=e=>String(e||'').trim().toLowerCase()
function check(ok,message='Access denied',status=403){
 if(!ok) throw Object.assign(new Error(message),{status})
}
function person(p,email){
 const m=p.members.find(m=>m.email===norm(email))
 check(m);return m
}
function pathTo(p,id){
 const chain=[]
 while(id!=null){
  const f=p.folders.find(f=>f.id===id)
  check(f&&!chain.includes(f),'Folder unavailable',404)
  chain.push(f)
  if(f.restricted) break
  id=f.parent
 }
 check(chain.length,'Folder unavailable',404)
 return chain
}
// Each grant is capped separately. A lead in one discipline gains no authority in another.
function effective(p,email,id){
 const m=person(p,email),chain=pathTo(p,id)
 if(m.admin)return {level:'Manage',download:true,via:['Project Admin']}
 let rank=0,download=false
 const via=[]
 for(const g of p.grants){
  const folder=chain.find(f=>f.id===g.folder)
  if(!folder)continue
  const team=g.team&&p.teams.find(t=>t.id===g.team)
  const role=team?team.people.find(x=>x.email===m.email)?.role:g.email===m.email?m.role:null
  const n=Math.min(caps.get(role)||0,levels.indexOf(g.level))
  if(n<=0)continue
  rank=Math.max(rank,n);download ||= g.download===true
  via.push((team?team.name:'Direct')+' · '+levels[n]+(folder.id!==id?' (inherited)':''))
 }
 return {level:levels[rank],download,via}
}
function allowed(p,email,id,action){
 const a=effective(p,email,id),rank=levels.indexOf(a.level)
 if(action==='download'||action==='export')return rank>0&&a.download
 if(action==='publish')return rank===4
 const need=new Map([['view',1],['review',2],['edit',3],['manage',4]])
 return need.has(action)&&rank>=need.get(action)
}
function versionAccess(p,email,fileId,version,action){
 const m=person(p,email)
 const file=(p.files||[]).find(f=>f.id===fileId)
 if(!file||!file.versions.includes(version))return false
 if(allowed(p,email,file.folder,action))return true
 if(!['view','review'].includes(action))return false
 return (p.shares||[]).some(s=>{
  if(s.file!==fileId||s.version!==version)return false
  const seat=p.teams.find(t=>t.id===s.team)?.people.find(x=>x.email===m.email)
  return seat&&caps.has(seat.role)&& (action==='view'||(s.level==='Review'&&caps.get(seat.role)>=2))
 })
}
function view(p,email){
 const m=person(p,email)
 const folders=p.folders.map(f=>({...f,...effective(p,email,f.id)})).filter(f=>f.level!=='None')
 const visible=new Set(folders.map(f=>f.id))
 for(const f of folders)if(!visible.has(f.parent))f.parent=null
 const managed=new Set(folders.filter(f=>f.level==='Manage').map(f=>f.id))
 const teams=p.teams.filter(t=>m.admin||managed.size||t.people.some(x=>x.email===m.email))
 .map(t=>m.admin?t:{id:t.id,name:t.name,people:t.people.filter(x=>x.email===m.email)})
  const files=(p.files||[]).filter(f=>managed.has(f.folder))
 const shares=(p.shares||[]).flatMap(s=>{
  const f=(p.files||[]).find(x=>x.id===s.file)
  if(!f||!f.versions.includes(s.version))return []
  if(managed.has(f.folder))return [{...s,name:f.name,manage:true}]
  if(!p.teams.some(t=>t.id===s.team&&t.people.some(x=>x.email===m.email)))return []
  if(!versionAccess(p,email,s.file,s.version,'view'))return []
  return [{id:s.id,name:f.name,file:s.file,version:s.version,team:s.team,level:versionAccess(p,email,s.file,s.version,'review')?'Review':'View'}]
 })
 const grants=p.grants.filter(g=>managed.has(g.folder)&&(m.admin||g.by===m.email))
 return {id:p.id,name:p.name,revision:p.revision,me:m,roles,levels:levels.slice(1),teams,folders,grants,files,shares,
 invites:m.admin?p.invites||[]:[],members:m.admin?p.members:m.owner?p.members.map(({email,admin,bootstrap})=>({email,admin,bootstrap})):[m],audit:m.admin?p.audit.slice(-12).reverse():[]}
}
function label(value){
 check(typeof value==='string'&&value.trim()&&value.trim().length<=80,'Enter a name of up to 80 characters',400)
 return value.trim()
}
function change(p,email,c){
 const m=person(p,email),actor=m.email
 check(c.revision===p.revision,'Access changed. Refresh and try again.',409)
 const q=structuredClone(p),team=q.teams.find(t=>t.id===c.team)
 const grant=q.grants.find(g=>g.id===c.id)
 const role=()=>{check(caps.has(c.role),'Unknown role',400);return c.role}
 const unique=name=>check(!q.teams.some(t=>t.id!==(c.op==='rename'?c.team:null)&&norm(t.name)===norm(name)),'Team name already used',409)
 let detail=''
 if(c.op==='shareVersion'||c.op==='unshare'){
  const old=q.shares?.find(s=>s.id===c.id)
  const f=q.files?.find(x=>x.id===(c.op==='unshare'?old?.file:c.file))
  check(f&&allowed(p,actor,f.folder,'publish'))
  if(c.op==='unshare'){
   check(old&&(m.admin||old.by===actor))
   q.shares=q.shares.filter(s=>s!==old)
   detail=f.name+' v'+old.version+' / '+q.teams.find(x=>x.id===old.team)?.name
  }else{
   check(team&&['View','Review'].includes(c.level)&&f.versions.includes(c.version),'Invalid version or team',400)
   q.shares ||= []
   check(!q.shares.some(s=>s.team===team.id&&s.file===f.id&&s.version===c.version),'Version already shared',409)
   q.shares.push({id:randomUUID(),file:f.id,version:c.version,team:team.id,level:c.level,by:actor})
   detail=f.name+' v'+c.version+' / '+team.name+' / '+c.level
  }
 }else if(c.op==='admin'){
  check(m.owner&&typeof c.enabled==='boolean')
  const target=person(q,c.email)
  check(!target.bootstrap && target.email!==m.email,'Cannot change inherited or own authority')
  check(c.enabled||q.members.some(x=>x.admin&&x!==target),'Keep one project administrator',409)
  target.admin=c.enabled
  detail=target.email+(target.admin?' / Project Admin':' / removed admin')
 }else if(c.op==='grant'||c.op==='revoke'){
  const folder=c.op==='grant'?c.folder:grant?.folder
  check(folder&&allowed(p,actor,folder,'manage'))
  detail=pathTo(q,folder)[0].name
  if(c.op==='revoke'){
   check(m.admin||grant.by===actor)
   q.grants=q.grants.filter(g=>g!==grant)
   detail+=' / '+(grant.email||q.teams.find(t=>t.id===grant.team)?.name)
  }else{
   check(levels.indexOf(c.level)>0,'Invalid level',400)
   check(m.admin||(team&&['View','Review'].includes(c.level)&&!c.download))
   check(Boolean(c.team)!==Boolean(c.email)&&(!c.team||team),'Choose one valid recipient',400)
   const target=team?{team:team.id}:{email:person(q,c.email).email}
   check(!q.grants.some(g=>g.folder===folder&&(team?g.team===team.id:g.email===target.email)),'Remove the existing grant first',409)
   q.grants.push({id:randomUUID(),folder,...target,level:c.level,download:c.download===true,by:actor})
   detail+=' / '+(team?.name||target.email)+' / '+c.level+(c.download?' + download':'')
  }
 }else{
  check(m.admin)
  switch(c.op){
   case 'invite':{
    const email=norm(c.email)
    check(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)&&email.length<=254)
    check(!q.members.some(x=>x.email===email)&&!q.invites.some(x=>x.email===email),'Already added',409)
    q.invites.push({id:randomUUID(),email,role:role(),by:actor,expires:new Date(Date.now()+7*86400000).toISOString()})
    detail='Invite '+email+' / '+c.role+' / 7 days';break
   }
   case 'cancelInvite':{
    const item=q.invites.find(i=>i.id===c.id)
    check(item);q.invites=q.invites.filter(i=>i!==item);detail='Withdraw invitation for '+item.email;break
   }
   case 'team':detail=label(c.name);unique(detail);q.teams.push({id:randomUUID(),name:detail,people:[]});break
   case 'rename':check(team);detail=label(c.name);unique(detail);team.name=detail;break
   case 'removeTeam':check(team);detail=team.name;q.teams=q.teams.filter(t=>t!==team);q.shares=(q.shares||[]).filter(s=>s.team!==team.id);q.grants=q.grants.filter(g=>g.team!==team.id);break
   case 'assign':case 'remove':{
    check(team);const target=person(q,c.email)
    team.people=team.people.filter(x=>x.email!==target.email)
    if(c.op==='assign')team.people.push({email:target.email,role:role()})
    detail=team.name+' / '+target.email+(c.op==='assign'?' / '+c.role:'');break
   }
   case 'role':{const target=person(q,c.email);target.role=role();detail=target.email+' / '+target.role;break}
   case 'restrict':{const f=pathTo(q,c.folder)[0];check(typeof c.restricted==='boolean');f.restricted=c.restricted;detail=f.name+' / '+(f.restricted?'restricted':'inherit');break}
   default:check(false,'Unknown operation',400)
  }
 }
 q.revision++
 q.audit.push({actor,op:c.op,detail,at:new Date().toISOString()})
 return q
}
function impact(p,q,email){
 const admin=person(p,email).admin,rows=[]
 for(const m of p.members)for(const f of p.folders){
  const before=effective(p,m.email,f.id),after=effective(q,m.email,f.id)
  if(JSON.stringify(before)===JSON.stringify(after))continue
  if(!admin&&!allowed(p,email,f.id,'manage'))continue
  rows.push({folder:(p.folders.find(x=>x.id===f.parent&&allowed(p,email,x.id,'view'))?.name||'')+(f.parent?' / ':'')+f.name,email:admin?m.email:null,before:before.level,after:after.level,download:after.download,via:admin?after.via:[]})
 }
 if(admin)for(const m of p.members){
  const all=new Map([...(p.shares||[]),...(q.shares||[])].map(s=>[s.file+':'+s.version,s]))
  for(const s of all.values()){
   const describe=data=>versionAccess(data,m.email,s.file,s.version,'review')?'Review':versionAccess(data,m.email,s.file,s.version,'view')?'View':'None'
   const before=describe(p),after=describe(q)
   if(before!==after)rows.push({folder:p.files.find(f=>f.id===s.file)?.name+' v'+s.version,email:m.email,before,after,via:[],download:versionAccess(q,m.email,s.file,s.version,'download')})
  }
 }
 return rows
}
module.exports={versionAccess,effective,allowed,view,change,impact,check,norm}
