'use strict'
const fs=require('fs')
const config=require('../release/production.json').publicConfiguration
for(const name of ['BIMCHAT_OWNERSHIP_REVIEW_DIGEST','BIMCHAT_OWNERSHIP_WRITER_DIGEST']){
 if(process.env[name]!==config[name])throw Error('Deployment configuration mismatch: '+name)
}
if(process.env.BIMCHAT_TEAM_ACCESS!=='1')process.exit(0)
const db=new (require('pg').Client)({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false}})
async function migrate(){
 await db.connect()
 try{
  await db.query('BEGIN')
  await db.query("SET LOCAL lock_timeout='5s'")
  await db.query('SELECT pg_advisory_xact_lock(193729,0)')
  await db.query(fs.readFileSync(__dirname+'/schema.sql','utf8'))
  await db.query('SELECT folders FROM bimchat_archive.projects LIMIT 0')
  await db.query('SELECT folder_id FROM revit_files LIMIT 0')
  await db.query('COMMIT')
  console.log('Team access schema ready')
 }catch(e){await db.query('ROLLBACK');throw e}finally{await db.end()}
}
migrate().catch(e=>{console.error('Team schema failed',e.code);process.exitCode=1})
