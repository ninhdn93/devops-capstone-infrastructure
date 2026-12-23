'use strict';

// Protected PROD approval/lease. No issuer, Docker commands, apply or deletion.
const fs=require('node:fs');
const {createHash,randomBytes}=require('node:crypto');
const {isDeepStrictEqual}=require('node:util');
const jobs=require('./job-policy');
const APPROVALS='/run/capstone/prod-approvals';
const STATE='/var/lib/capstone/prod-deployment-state';
const ID=/^AUTH-PROD-DEPLOY-[A-Z0-9-]{1,64}$/;
const HASH=/^[a-f0-9]{64}$/;
const UID=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const contextKeys=['authorizationId','jobName','buildNumber','infrastructureCommit',
    'releaseSha256','bindingSha256','manifestSha256','clusterUID','namespaceUID',
    'databaseContainerId','databaseImage','databaseFingerprint','backupSha256','stagingEvidenceSha256'];
const reviewKeys=['registry','rawScan','infrastructure','staging','backupRestore'];
const leases=new WeakSet();
const sha=b=>createHash('sha256').update(b).digest('hex');
function check(ok,code){if(!ok)throw new Error(code);}
function exact(value,keys,code){check(value && typeof value==='object' && !Array.isArray(value) &&
    Object.keys(value).sort().join('|')===[...keys].sort().join('|'),code);}
function time(value){check(typeof value==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value),'INVALID_PROD_APPROVAL_TIME');
    const n=Date.parse(value);check(Number.isFinite(n)&&new Date(n).toISOString()===value,'INVALID_PROD_APPROVAL_TIME');return n;}
function validateContext(c){
    exact(c,contextKeys,'INVALID_PROD_CONTEXT');
    check(typeof c.authorizationId==='string'&&ID.test(c.authorizationId),'INVALID_PROD_APPROVAL_ID');
    check(jobs.allowed(c.jobName)&&typeof c.buildNumber==='string'&&/^[1-9][0-9]*$/.test(c.buildNumber),'INVALID_PROD_BUILD');
    check(typeof c.infrastructureCommit==='string'&&/^[a-f0-9]{40}$/.test(c.infrastructureCommit),'INVALID_PROD_SOURCE');
    for(const key of ['releaseSha256','bindingSha256','manifestSha256','databaseContainerId','backupSha256','stagingEvidenceSha256'])
        check(typeof c[key]==='string'&&HASH.test(c[key]),'INVALID_PROD_CONTEXT_HASH');
    check(UID.test(c.clusterUID)&&UID.test(c.namespaceUID),'INVALID_PROD_TARGET_UID');
    check(typeof c.databaseImage==='string'&&/^sha256:[a-f0-9]{64}$/.test(c.databaseImage),'INVALID_PROD_DB_IMAGE');
    check(typeof c.databaseFingerprint==='string'&&(/^[0-9]+\|[a-f0-9]{32}$/.test(c.databaseFingerprint)||c.databaseFingerprint==='NO_TODOS_TABLE'),'INVALID_PROD_DB_FINGERPRINT');
    return Object.freeze({...c});
}
function validateProdApproval(document,expected,now){
    const context=validateContext(expected);
    exact(document,['schemaVersion','environment','decision','issuedAt','expiresAt','context','reviews'],'INVALID_PROD_APPROVAL_SCHEMA');
    check(document.schemaVersion===1&&document.environment==='PROD'&&document.decision==='APPROVED','PROD_APPROVAL_DENIED');
    validateContext(document.context);
    check(isDeepStrictEqual(document.context,context),'PROD_APPROVAL_CONTEXT_MISMATCH');
    exact(document.reviews,reviewKeys,'INVALID_PROD_REVIEW_SCHEMA');
    check(reviewKeys.every(k=>document.reviews[k]==='VERIFIED'),'PROD_REVIEW_REQUIRED');
    const issued=time(document.issuedAt),expires=time(document.expiresAt);
    check(Number.isSafeInteger(now)&&now>0&&issued<=now&&now<expires&&expires>issued&&expires-issued<=900000,'PROD_APPROVAL_EXPIRED');
    return context;
}
function directory(path,uid,publicRead=false){
    const s=fs.lstatSync(path);
    check(s.isDirectory()&&!s.isSymbolicLink()&&fs.realpathSync(path)===path&&s.uid===uid&&
        (s.mode&(publicRead?0o022:0o077))===0,'UNSAFE_PROD_DIRECTORY');
}
function file(path,uid){
    const fd=fs.openSync(path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    try{
        const s=fs.fstatSync(fd);
        check(fs.realpathSync(path)===path&&s.isFile()&&s.uid===uid&&s.nlink===1&&
            (s.mode&(uid===0?0o022:0o077))===0&&s.size>0&&s.size<=65536,'UNSAFE_PROD_FILE');
        const raw=fs.readFileSync(fd),after=fs.fstatSync(fd);
        check(raw.length===s.size&&after.size===s.size&&after.mtimeMs===s.mtimeMs,'PROD_FILE_CHANGED');
        return {raw,value:JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw))};
    }finally{fs.closeSync(fd);}
}
function protectedLayout(){
    check(process.platform==='linux'&&process.getuid()===1000,'PROD_EXECUTOR_IDENTITY_REQUIRED');
    const mounts=fs.readFileSync('/proc/self/mountinfo','utf8').trim().split('\n').map(l=>l.split(' '));
    for(const [path,mode]of [[APPROVALS,'ro'],[STATE,'rw']]){
        const m=mounts.filter(f=>f[4]===path);
        check(m.length===1&&m[0][5].split(',').includes(mode)&&
            !mounts.some(f=>f[4].startsWith(path+'/')),'PROD_MOUNT_REQUIRED');
        if(path===STATE)check(['ext4','xfs','btrfs'].includes(m[0][m[0].indexOf('-')+1]),'PROD_PERSISTENT_STORAGE_REQUIRED');
    }
    directory(APPROVALS,0,true);
    for(const path of [STATE,STATE+'/consumed',STATE+'/completed'])directory(path,1000);
}
function syncDir(path){const fd=fs.openSync(path,'r');try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
function writeExclusive(path,value){const fd=fs.openSync(path,'wx',0o600);try{fs.writeFileSync(fd,JSON.stringify(value)+'\n');fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
function acquireProdLease(expected){
    const context=validateContext(expected);
    protectedLayout();
    const approvalPath=APPROVALS+'/'+context.authorizationId+'.json';
    const approved=file(approvalPath,0);validateProdApproval(approved.value,context,Date.now());
    const approvalHash=sha(approved.raw),lock=STATE+'/prod.lock';
    const owner={schemaVersion:1,context,approvalHash,lockToken:randomBytes(32).toString('hex')};
    try{fs.mkdirSync(lock,{mode:0o700});}catch(e){if(e.code==='EEXIST')throw new Error('PROD_LOCK_HELD');throw e;}
    syncDir(STATE);writeExclusive(lock+'/owner.json',owner);syncDir(lock);
    // All failures after acquisition deliberately retain the lock and evidence.
    validateProdApproval(file(approvalPath,0).value,context,Date.now());
    const consumed=STATE+'/consumed/'+context.authorizationId+'.json';
    const marker={...owner,consumedAt:new Date().toISOString()};
    try{writeExclusive(consumed,marker);}catch(e){if(e.code==='EEXIST')throw new Error('PROD_APPROVAL_ALREADY_CONSUMED');throw e;}
    syncDir(STATE+'/consumed');
    let completed=false;
    function assertCurrent(){
        check(!completed,'PROD_LEASE_CLOSED');protectedLayout();directory(lock,1000);
        const current=file(approvalPath,0);validateProdApproval(current.value,context,Date.now());
        check(sha(current.raw)===approvalHash,'PROD_APPROVAL_BYTES_CHANGED');
        check(isDeepStrictEqual(file(lock+'/owner.json',1000).value,owner),'PROD_LOCK_OWNER_MISMATCH');
        check(isDeepStrictEqual(file(consumed,1000).value,marker),'PROD_CONSUMPTION_MISMATCH');
        return Object.freeze({...context});
    }
    assertCurrent();
    const lease=Object.freeze({
        assertCurrent,
        complete(verificationSha256){
            check(typeof verificationSha256==='string'&&HASH.test(verificationSha256),'PROD_VERIFICATION_RECEIPT_REQUIRED');assertCurrent();
            const destination=STATE+'/completed/'+context.authorizationId;
            check(!fs.existsSync(destination),'PROD_HISTORY_ALREADY_EXISTS');
            writeExclusive(lock+'/result.json',{schemaVersion:1,status:'VERIFIED_BY_EXECUTOR',context,
                verificationSha256,finishedAt:new Date().toISOString()});syncDir(lock);
            // Preserve successful lock/owner/result by atomic rename, never delete.
            fs.renameSync(lock,destination);syncDir(STATE);syncDir(STATE+'/completed');completed=true;
            return Object.freeze({authorizationId:context.authorizationId,historyRetained:true,lockHeld:false});
        }
    });
    leases.add(lease);return lease;
}
function assertProdLease(lease){check(leases.has(lease),'MOUNTED_PROD_LEASE_REQUIRED');return lease.assertCurrent();}
module.exports=Object.freeze({validateProdApproval,acquireProdLease,assertProdLease});
