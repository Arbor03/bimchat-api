'use strict';
// Publication check: compare source bytes and reviewed public pins. No network or credentials.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
const read=name=>JSON.parse(fs.readFileSync(path.join(root,name),'utf8').replace(/^\uFEFF/,''));
const hash=value=>crypto.createHash('sha256').update(value).digest('hex').toUpperCase();
const canonical=value=>Array.isArray(value)?'['+value.map(canonical).join(',')+']':value&&typeof value==='object'?'{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}':JSON.stringify(value);
const manifest=read('release/manifest.json'),release=read('release/production.json'),review=read('ownership-review.json');
assert.equal(manifest.files.length,123,'Unexpected reviewed runtime inventory');
assert.equal(new Set(manifest.files.map(file=>file.path)).size,123,'Duplicate runtime inventory entry');
for(const file of manifest.files){
 assert(!path.isAbsolute(file.path)&&!file.path.split(/[\\/]/).includes('..'),'Invalid manifest path');
 assert.equal(hash(fs.readFileSync(path.join(root,file.path))),file.sha256,'Unreviewed runtime change: '+file.path);
}
assert.equal(hash(canonical(review)),manifest.newDigest,'Review digest mismatch');
assert.equal(release.publicConfiguration.BIMCHAT_OWNERSHIP_REVIEW_DIGEST,manifest.newDigest);
assert.equal(release.publicConfiguration.BIMCHAT_OWNERSHIP_WRITER_DIGEST,review.writerInventoryDigest);
const writers=read('ownership-writer-inventory.json');
assert.equal(hash(canonical(writers)),review.writerInventoryDigest,'Writer inventory digest mismatch');
const runtimePins=new Map(manifest.files.map(file=>[file.path,file.sha256]));
for(const path of ['archive-folders/library.cjs','team-access/workspace.cjs','team-access/issue-history.cjs','team-access/issue-engine.mjs','team-access/issue-worker.mjs'])assert(writers.some(x=>x.path===path)&&runtimePins.has(path),'Missing clash register dependency '+path)
for(const file of writers)assert.equal(file.sha256,runtimePins.get(file.path),'Writer source mismatch: '+file.path);
assert.equal(release.publicConfiguration.BIMCHAT_HISTORY_CHECKPOINT_FILE_ID,String(review.fileId),'Checkpoint pilot scope');
assert.equal(release.driveBuild,manifest.newBuild);
const approved={'arbor.p@aedbim.com':manifest.newBuild,'info@aedbim.com':manifest.oldBuild};
assert.deepEqual(release.driveBuildByParticipant,approved);
assert.deepEqual(review.participants.map(p=>p.email).sort(),Object.keys(approved).sort());
for(const p of review.participants)assert.equal(p.agentBuild,approved[p.email],'Client build mismatch');
assert.equal(release.addinBuild,manifest.newAddin);
const addins={'arbor.p@aedbim.com':manifest.newAddin,'info@aedbim.com':manifest.oldAddin};
assert.deepEqual(release.addinBuildByParticipant,addins);
for(const p of review.participants)assert.equal(p.addinBuild,addins[p.email],'Add-in build mismatch');
if(process.argv.includes('--environment')){
 for(const [key,value] of Object.entries(release.publicConfiguration))assert.equal(process.env[key],value,'Deployment configuration mismatch: '+key);
}
console.log('Verified 123 runtime files, writer sources, pilot model, review digest and client build.');
