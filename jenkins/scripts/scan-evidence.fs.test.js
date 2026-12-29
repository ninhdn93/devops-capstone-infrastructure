'use strict';
// Isolated filesystem fixtures only. Creates new directories/files, never deletes.
const fs=require('node:fs'),assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {recordScan,recordManifests}=require('./scan-evidence');
const sha=b=>'sha256:'+createHash('sha256').update(b).digest('hex');
const env={JOB_NAME:'capstone-ci-release',BUILD_NUMBER:'900',BUILD_URL:'http://127.0.0.1:8085/job/capstone-ci-release/900/'};
const raw=Buffer.from(JSON.stringify({SchemaVersion:2,ArtifactType:'container_image',ArtifactName:'synthetic-image',Metadata:{ImageID:'sha256:'+'b'.repeat(64)},Results:[{Target:'synthetic-target'}]})+'\n');
const summary={image:'synthetic-image',imageId:'sha256:'+'b'.repeat(64),reportDigest:sha(raw)};
const root=fs.mkdtempSync('/teststate/evidence-');
recordScan('backend',raw,summary,env,root);
const file=root+'/ci-evidence/900/backend.trivy.json';assert.deepEqual(fs.readFileSync(file),raw);assert.equal(fs.statSync(file).mode&0o777,0o600);
assert.throws(()=>recordScan('backend',raw,summary,env,root),{message:'SCAN_ARCHIVE_ALREADY_EXISTS'});assert.deepEqual(fs.readFileSync(file),raw);
console.log('PASS Exact bytes and private mode retained; replay cannot overwrite');
const symlinkRoot=fs.mkdtempSync('/teststate/evidence-link-'),target=fs.mkdtempSync('/teststate/link-target-');
fs.symlinkSync(target,symlinkRoot+'/ci-evidence');
assert.throws(()=>recordScan('backend',raw,summary,env,symlinkRoot),{message:'UNSAFE_SCAN_ARCHIVE_DIRECTORY'});assert.equal(fs.readdirSync(target).length,0);
console.log('PASS Symlink target refused before any evidence write');
const badRoot=fs.mkdtempSync('/teststate/evidence-context-');
assert.throws(()=>recordScan('backend',raw,summary,{...env,BUILD_URL:'http://127.0.0.1:8085/job/foreign/900/'},badRoot),{message:'INVALID_SCAN_ARCHIVE_CONTEXT'});assert.equal(fs.readdirSync(badRoot).length,0);
console.log('PASS Wrong build context refused without creating archive path');
const auth=root+'/auth-fixture';fs.mkdirSync(auth,{mode:0o700});
const images={};for(const name of ['backend','frontend']){const bytes=Buffer.from('{"schemaVersion":2,"synthetic":"'+name+'"}');fs.writeFileSync(auth+'/'+name+'.json',bytes);images[name]={digest:sha(bytes)};}
fs.writeFileSync(root+'/release-images.json',JSON.stringify({jobName:env.JOB_NAME,buildNumber:env.BUILD_NUMBER,images}));
recordManifests({...env,DOCKER_CONFIG:auth},root);
for(const name of ['backend','frontend'])assert.deepEqual(fs.readFileSync(root+'/ci-evidence/900/'+name+'.manifest.json'),fs.readFileSync(auth+'/'+name+'.json'));
console.log('PASS Manifest archive contains only exact digest-bound public files');
console.log('SCAN_EVIDENCE_FILESYSTEM_TESTS=4/4 (isolated; retained; no deletion)');

const scanOnlyEnv={JOB_NAME:'capstone-ci-git-trigger-test',BUILD_NUMBER:'901',BUILD_URL:'http://127.0.0.1:8085/job/capstone-ci-git-trigger-test/901/'};
const scanOnlyRoot=fs.mkdtempSync('/teststate/evidence-scan-only-');
recordScan('backend',raw,summary,scanOnlyEnv,scanOnlyRoot);
assert.deepEqual(fs.readFileSync(scanOnlyRoot+'/ci-evidence/901/backend.trivy.json'),raw);
const scanOnlyImages={};
for(const name of ['backend','frontend']) scanOnlyImages[name]={digest:sha(Buffer.from('{"synthetic":"'+name+'"}'))};
fs.writeFileSync(scanOnlyRoot+'/release-images.json',JSON.stringify({jobName:scanOnlyEnv.JOB_NAME,buildNumber:scanOnlyEnv.BUILD_NUMBER,images:scanOnlyImages}));
assert.throws(()=>recordManifests({...scanOnlyEnv,DOCKER_CONFIG:auth},scanOnlyRoot),{message:'INVALID_SCAN_ARCHIVE_CONTEXT'});
assert.equal(fs.existsSync(scanOnlyRoot+'/ci-evidence/901/backend.manifest.json'),false);
console.log('PASS Scan-only job retains valid scan evidence but cannot archive release manifests');
