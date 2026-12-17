'use strict';
// P03 candidate: synthetic orchestration only. No live adapter or CLI deployment.
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const releaseValidator = require('./validate-release');
const gate = require('./deployment-gate');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');
const check = (ok, code) => { if (!ok) throw new Error(code); };
const freeze = o => { if (o && typeof o === 'object') { Object.values(o).forEach(freeze); Object.freeze(o); } return o; };
const copy = o => freeze(JSON.parse(JSON.stringify(o)));
const digest = /^[a-f0-9]{64}$/;
const services = ['backend','frontend','nginx','postgres'];
const fp = /^\d+\|[a-f0-9]{32}$/;
function equalImages(a,b) { return a && Object.keys(a).sort().join('|') === services.join('|') && services.every(k => a[k] === b[k]); }
function requireAck(value, code) { check(value === true, code); }
async function runSynthetic(input, adapters, store, clock) {
    // Only a private memory-store wrapper is accepted; no filesystem store.
    check(memoryStores.has(store), 'SYNTHETIC_STORE_REQUIRED');
    check(input && input.mode === 'SYNTHETIC_ONLY', 'SYNTHETIC_MODE_REQUIRED');
    check(typeof clock === 'function', 'CLOCK_REQUIRED');
    for (const name of ['preflight','backup','apply','verify','record']) check(typeof adapters[name] === 'function', 'ADAPTER_REQUIRED');
    const auth = copy(input.auth), expected = copy(input.authExpected);
    const releaseBytes = Buffer.from(input.releaseBytes);
    const envText = input.envText;
    const releaseExpected = copy(input.releaseExpected);
    let stage = 'validation', owner = null, backup = null, applied = false;
    let successEvidenceRecorded = false;
    const audit = [];
    const context = () => freeze({ authorizationId: expected.authorizationId, releaseSha256: expected.releaseSha256, buildNumber: expected.buildNumber });
    try {
        check(gate.validateMode(input.publish,input.deploy) === 'CI_PUBLISH_DEPLOY','DEPLOY_NOT_REQUESTED');
        check(sha(releaseBytes) === expected.releaseSha256,'RELEASE_BYTES_MISMATCH');
        const release = copy(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(releaseBytes)));
        check(releaseExpected.jobName === expected.jobName && releaseExpected.buildNumber === expected.buildNumber,'CONTEXT_MISMATCH');
        const validate = () => releaseValidator.validateRelease(release,envText,{...releaseExpected,now:clock()});
        const manifest = copy(validate());
        gate.validateAuthorization(auth,expected,clock());
        stage = 'acquire';
        owner = gate.beginDeployment(store,auth,expected,input.publish,input.deploy,clock);
        stage = 'preflight';
        const p = copy(await adapters.preflight(manifest,context()));
        check(p && p.registryContentVerified === true && p.scanIdentityVerified === true && p.infrastructurePinned === true && p.environment === 'DEV' && p.releaseSha256 === expected.releaseSha256 && equalImages(p.images,manifest.images) && fp.test(p.databaseFingerprint) && typeof p.clusterId === 'string' && p.clusterId.length > 0,'PREFLIGHT_REJECTED');
        audit.push(stage);
        stage = 'backup';
        store.assertOwner(owner);
        backup = copy(await adapters.backup(p,context()));
        check(backup && typeof backup.id === 'string' && /^[A-Za-z0-9_-]{1,100}$/.test(backup.id) && digest.test(backup.sha256) && Number.isSafeInteger(backup.bytes) && backup.bytes > 0 && backup.integrityVerified === true && backup.restoreValidated === true && backup.clusterId === p.clusterId && backup.databaseFingerprint === p.databaseFingerprint && backup.releaseSha256 === expected.releaseSha256,'BACKUP_REJECTED');
        audit.push(stage);
        stage = 'recheck';
        validate();
        gate.validateAuthorization(auth,expected,clock());
        store.assertOwner(owner);
        audit.push(stage);
        stage = 'apply';
        applied = true; // attempted, not proof of success
        requireAck(await adapters.apply(manifest,backup,context()),'APPLY_REJECTED');
        audit.push(stage);
        stage = 'verify';
        store.assertOwner(owner);
        const v = copy(await adapters.verify(manifest,backup,context()));
        check(v && v.healthy === true && v.apiVerified === true && v.databaseFingerprint === p.databaseFingerprint && v.clusterId === p.clusterId && v.releaseSha256 === expected.releaseSha256 && equalImages(v.images,manifest.images),'POST_VERIFY_REJECTED');
        audit.push(stage);
        stage = 'success-evidence';
        store.assertOwner(owner);
        requireAck(await adapters.record(freeze({...context(),status:'VERIFIED_PENDING_LOCK_RELEASE',backupId:backup.id,backupSha256:backup.sha256,verification:v,audit:[...audit]})),'EVIDENCE_REJECTED');
        successEvidenceRecorded = true;
        stage = 'release';
        gate.finishDeployment(store,owner,true);
        return freeze({status:'PASS',lockRetained:store.state().locked,successEvidenceRecorded,applyAttempted:applied,audit:[...audit,'release'],automaticRollback:false});
    } catch (_) {
        let failureEvidenceRecorded = false;
        // Never expose arbitrary adapter errors, owner token or secrets.
        try { failureEvidenceRecorded = (await adapters.record(freeze({...context(),status:'FAILED',stage,applyAttempted:applied,successEvidenceRecorded,backupId:backup && typeof backup.id === 'string' && /^[A-Za-z0-9_-]{1,100}$/.test(backup.id) ? backup.id : null}))) === true; } catch (_) { /* remain blocked */ }
        return freeze({status:'BLOCKED',stage,lockRetained:store.state().locked,applyAttempted:applied,successEvidenceRecorded,failureEvidenceRecorded,automaticRollback:false});
    }
}
const memoryStores = new WeakSet();
function syntheticStore() { const s = gate.createMemoryStore(); memoryStores.add(s); return s; }
async function selfTest() {
    const now = 1796630000000;
    function fixture() {
        let time = now;
        const revision = 'a'.repeat(40), d = 'sha256:'+'b'.repeat(64), ns='ghcr.io/ninhdn93/capstone-';
        const app = k => ({gitSha:revision,tag:ns+k+':'+revision,digest:d,reference:ns+k+'@'+d,configDigest:'sha256:'+'c'.repeat(64),platform:'linux/amd64'});
        const release={schemaVersion:1,buildNumber:'999',jobName:'capstone-ci',buildUrl:'http://jenkins/job/capstone-ci/999/',createdAt:new Date(now-1000).toISOString(),images:{backend:app('backend'),frontend:app('frontend')}};
        const releaseBytes=Buffer.from(JSON.stringify(release));
        const expected={authorizationId:'AUTH-DEV-DEPLOY-TEST-P03',jobName:'capstone-ci',buildNumber:'999',infrastructureCommit:revision,releaseSha256:sha(releaseBytes)};
        const images={backend:app('backend').reference,frontend:app('frontend').reference,nginx:ns+'nginx@sha256:1bd9f4930727a907a603e5f112d3871c7dbc3be1d79c0271a6ed24c7adfb313d',postgres:ns+'postgres@sha256:df1dded8abe2d101a7550fcf40ba0f042fcf9cdbbdc771ae006d59c6678a8857'};
        const input={mode:'SYNTHETIC_ONLY',publish:true,deploy:true,releaseBytes,envText:Object.entries(images).map(([k,v])=>k.toUpperCase()+'_IMAGE='+v).join('\n'),releaseExpected:{jobName:release.jobName,buildNumber:'999',buildUrl:release.buildUrl,buildStartedAt:now-60000,backendSha:revision,frontendSha:revision},authExpected:expected,auth:{schemaVersion:1,...expected,decision:'APPROVED',environment:'DEV',issuedAt:new Date(now-1000).toISOString(),expiresAt:new Date(now+60000).toISOString()}};
        const base={releaseSha256:expected.releaseSha256,clusterId:'synthetic-cluster',databaseFingerprint:'1|'+'a'.repeat(32)};
        const calls=[], store=syntheticStore();
        const adapters={preflight:async()=>{calls.push('preflight');return {...base,images,environment:'DEV',registryContentVerified:true,scanIdentityVerified:true,infrastructurePinned:true};},backup:async()=>{calls.push('backup');return {...base,id:'backup-test',sha256:'d'.repeat(64),bytes:100,integrityVerified:true,restoreValidated:true};},apply:async()=>{calls.push('apply');return true;},verify:async()=>{calls.push('verify');return {...base,images,healthy:true,apiVerified:true};},record:async e=>{calls.push(e.status);return true;}};
        return {input,adapters,store,calls,clock:()=>time,expire:()=>{time=now+60000;}};
    }
    let count=0;
    async function test(name, mutate, expectedStage, locked, apply) {
        const f=fixture(); await mutate(f);
        const r=await runSynthetic(f.input,f.adapters,f.store,f.clock);
        assert.equal(r.status,expectedStage===null?'PASS':'BLOCKED');
        if(expectedStage!==null) assert.equal(r.stage,expectedStage);
        assert.equal(r.lockRetained,locked); assert.equal(r.applyAttempted,apply); assert.equal(r.automaticRollback,false);
        if(expectedStage===null) { assert.deepEqual(f.calls,['preflight','backup','apply','verify','VERIFIED_PENDING_LOCK_RELEASE']); assert.equal(f.store.state().consumed,1); }
        else if(expectedStage!=='release') assert.equal(r.successEvidenceRecorded,false);
        count++; console.log('[PASS] '+name);
    }
    await test('Verified success and owner release',()=>{},null,false,true);
    await test('Reject release byte drift',f=>{f.input.releaseBytes=Buffer.from('{}');},'validation',false,false);
    await test('Reject deployment without publish',f=>{f.input.publish=false;},'validation',false,false);
    await test('Reject denied authorization',f=>{f.input.auth.decision='DENIED';},'validation',false,false);
    await test('Reject expired authorization before lock',f=>f.expire(),'validation',false,false);
    await test('Reject concurrent lock',f=>{f.store.acquire({other:true});},'acquire',true,false);
    await test('Reject missing preflight proof',f=>{f.adapters.preflight=async()=>({});},'preflight',true,false);
    await test('Reject scan binding failure',f=>{const old=f.adapters.preflight;f.adapters.preflight=async()=>({...await old(),scanIdentityVerified:false});},'preflight',true,false);
    await test('Reject backup integrity failure',f=>{const old=f.adapters.backup;f.adapters.backup=async()=>({...await old(),integrityVerified:false});},'backup',true,false);
    await test('Reject backup restore untested',f=>{const old=f.adapters.backup;f.adapters.backup=async()=>({...await old(),restoreValidated:false});},'backup',true,false);
    await test('Reject backup fingerprint drift',f=>{const old=f.adapters.backup;f.adapters.backup=async()=>({...await old(),databaseFingerprint:'0|'+'b'.repeat(32)});},'backup',true,false);
    await test('Reject expired authorization after backup',f=>{const old=f.adapters.backup;f.adapters.backup=async()=>{const b=await old();f.expire();return b;};},'recheck',true,false);
    await test('Reject lost ownership before apply',f=>{const old=f.adapters.backup;f.adapters.backup=async()=>{const b=await old();f.store.assertOwner=()=>{throw Error('lost');};return b;};},'recheck',true,false);
    await test('Retain lock on apply false',f=>{f.adapters.apply=async()=>false;},'apply',true,true);
    await test('Retain lock on apply exception',f=>{f.adapters.apply=async()=>{throw Error('synthetic');};},'apply',true,true);
    await test('Reject unhealthy post-state',f=>{const old=f.adapters.verify;f.adapters.verify=async()=>({...await old(),healthy:false});},'verify',true,true);
    await test('Reject database drift after apply',f=>{const old=f.adapters.verify;f.adapters.verify=async()=>({...await old(),databaseFingerprint:'0|'+'b'.repeat(32)});},'verify',true,true);
    await test('Reject image drift after apply',f=>{const old=f.adapters.verify;f.adapters.verify=async()=>({...await old(),images:{}});},'verify',true,true);
    await test('Retain lock when evidence rejects',f=>{f.adapters.record=async()=>false;},'success-evidence',true,true);
    await test('Retain lock when evidence throws',f=>{f.adapters.record=async()=>{throw Error('synthetic');};},'success-evidence',true,true);
    await test('Retain lock when release fails',f=>{f.store.release=()=>{throw Error('synthetic');};},'release',true,true);
    assert.equal(count,21); console.log('P03_SELF_TESTS='+count+'/21');
}
module.exports={runSynthetic,syntheticStore,selfTest};
if(require.main===module){if(process.argv.length!==3||process.argv[2]!=='--self-test'){console.error('UNSUPPORTED_EXECUTION_MODE');process.exitCode=1;}else selfTest().catch(()=>{console.error('P03_SELF_TEST_FAILED');process.exitCode=1;});}
