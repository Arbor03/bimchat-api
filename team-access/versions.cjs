'use strict'
function parse(value){
 if(typeof value!=='string'||!(/^[1-9]\d{0,9}$/).test(value)||Number(value)>2147483647)throw Error('Invalid version')
 return Number(value)
}
// Caller holds the writer transaction (including conversion and latest pointer).
async function publish(db,file,key,map,email,convert){
 const {rows:[current]}=await db.query('SELECT * FROM revit_files WHERE id=$1 FOR UPDATE',[file])
 if(!current)throw Error('Unknown model')
 const find=async k=>(await db.query('SELECT version,mapped FROM viewer_versions WHERE file_id=$1 AND ifc_key=$2',[file,k])).rows[0]
 const prior=await find(key)
 if(prior)return prior
 async function snapshot(who){
  const {rows:[row]}=await db.query(`INSERT INTO viewer_versions(file_id,version,published_at,publisher,ifc_key,frag_key,mapped)
   SELECT id,(SELECT coalesce(max(version),0)+1 FROM viewer_versions WHERE file_id=$1),ifc_uploaded_at,$2,ifc_r2_key,frag_r2_key,
   (SELECT count(*) FROM element_mapping WHERE file_id=$1) FROM revit_files WHERE id=$1 AND frag_status='ready' RETURNING version,mapped`,[file,who])
  await db.query('INSERT INTO viewer_elements SELECT file_id,$2,element_id,ifc_guid,element_name FROM element_mapping WHERE file_id=$1',[file,row.version])
  return row
 }
 if(current.frag_status==='ready'&&current.ifc_r2_key&&current.frag_r2_key&&!await find(current.ifc_r2_key)){
  const saved=await snapshot(null)
  if(current.ifc_r2_key===key)return saved
 }
 if(!/^web-ifc\/file-\d+\/[a-f0-9-]{36}\/model\.ifc$/.test(key)||!key.startsWith('web-ifc/file-'+file+'/'))throw Error('Fresh upload required')
 await convert(file,key)
 await db.query('UPDATE revit_files SET ifc_r2_key=$1,ifc_uploaded_at=clock_timestamp() WHERE id=$2',[key,file])
 await db.query('DELETE FROM element_mapping WHERE file_id=$1',[file])
 if(map.length)await db.query(`INSERT INTO element_mapping(file_id,element_id,ifc_guid,element_name)
 SELECT $1,* FROM unnest($2::bigint[],$3::text[],$4::text[])`,[file,map.map(x=>x.elementId),map.map(x=>x.ifcGuid),map.map(x=>x.name||'')])
 return snapshot(email)
}
async function list(db,id,email){
 return (await db.query(`SELECT v.version,v.published_at AS "publishedAt",v.publisher,v.mapped,
 (v.ifc_key=f.ifc_r2_key AND v.frag_key=f.frag_r2_key) AS latest
 FROM viewer_versions v JOIN revit_files f ON f.id=v.file_id
 WHERE f.id=$1 AND EXISTS(SELECT 1 FROM project_members WHERE project_id=f.project_id AND user_email=$2)
 ORDER BY v.version DESC`,[id,email])).rows
}
module.exports={publish,list,parse}

