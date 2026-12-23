'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {verifyArchivedScan,attestArtifactBytes}=require('./scan-evidence');
const {scan}=require('./scan-binding');
const sha=b=>'sha256:'+createHash('sha256').update(b).digest('hex');
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
function fixture(){
 const revision='a'.repeat(40),image='capstone-backend:'+revision;
 const report={SchemaVersion:2,ArtifactType:'container_image',ArtifactName:image,Metadata:{ImageID:'sha256:'+'b'.repeat(64)},Results:[{Target:'synthetic-only',Vulnerabilities:[]}]};
 const raw=Buffer.from(JSON.stringify(report,null,2)+'\r\n');
 return {revision,image,report,raw,summary:{image,imageId:report.Metadata.ImageID,reportDigest:sha(raw)}};
}
test('Original raw bytes verify without reserialization',()=>{const f=fixture(),before=Buffer.from(f.raw);assert.equal(verifyArchivedScan(f.raw,f.summary).rawBytesVerified,true);assert.deepEqual(f.raw,before);});
test('Changed report bytes rejected',()=>{const f=fixture();assert.throws(()=>verifyArchivedScan(Buffer.concat([f.raw,Buffer.from(' ')]),f.summary),{message:'ARCHIVED_SCAN_DIGEST_MISMATCH'});});
test('Different image identity rejected',()=>{const f=fixture();assert.throws(()=>verifyArchivedScan(f.raw,{...f.summary,imageId:'sha256:'+'c'.repeat(64)}),{message:'ARCHIVED_SCAN_IDENTITY_MISMATCH'});});
test('Vulnerabilities cannot be hidden by a successful scanner exit',()=>{const f=fixture();f.report.Results[0].Vulnerabilities=[{VulnerabilityID:'synthetic',Severity:'HIGH'}];const raw=Buffer.from(JSON.stringify(f.report));assert.throws(()=>verifyArchivedScan(raw,{...f.summary,reportDigest:sha(raw)}),{message:'ARCHIVED_SCAN_FINDINGS_REJECTED'});});
test('No result inventory rejected',()=>{const f=fixture();f.report.Results=[];const raw=Buffer.from(JSON.stringify(f.report));assert.throws(()=>verifyArchivedScan(raw,{...f.summary,reportDigest:sha(raw)}),{message:'ARCHIVED_SCAN_FINDINGS_REJECTED'});});
test('Invalid JSON rejected even with matching hash',()=>{const f=fixture(),raw=Buffer.from('{');assert.throws(()=>verifyArchivedScan(raw,{...f.summary,reportDigest:sha(raw)}),{message:'INVALID_ARCHIVED_SCAN_JSON'});});
test('Scanner sink receives the exact validated bytes and summary',()=>{const f=fixture();let calls=0;const result=scan('backend',f.revision,()=>({status:0,stdout:f.raw}),(raw,summary)=>{calls++;assert.strictEqual(raw,f.raw);assert.deepEqual(summary,f.summary);});assert.equal(calls,1);assert.deepEqual(result,f.summary);});
test('Failed retention blocks successful scan summary',()=>{const f=fixture();assert.throws(()=>scan('backend',f.revision,()=>({status:0,stdout:f.raw}),()=>{throw Error('SINK_FAILED');}),{message:'SINK_FAILED'});});
test('Failed scan cannot produce retained trusted evidence',()=>{const f=fixture();let calls=0;assert.throws(()=>scan('backend',f.revision,()=>({status:1,stdout:f.raw}),()=>{calls++;}),{message:'TRIVY_GATE_FAILED'});assert.equal(calls,0);});
test('Publisher attestation binds independently logged hashes to exact bytes',()=>{const release=Buffer.from('{"synthetic":true}'),binding=Buffer.from(JSON.stringify({releaseSha256:sha(release).slice(7)}));assert.deepEqual(attestArtifactBytes(release,binding),{releaseSha256:sha(release).slice(7),bindingSha256:sha(binding).slice(7)});});
test('Publisher cannot attest to a binding for different release bytes',()=>assert.throws(()=>attestArtifactBytes(Buffer.from('{}'),Buffer.from(JSON.stringify({releaseSha256:'0'.repeat(64)}))),{message:'ATTESTATION_RELEASE_MISMATCH'}));
console.log('SCAN_EVIDENCE_TESTS='+passed+'/11 (synthetic; no Docker or registry calls)');
