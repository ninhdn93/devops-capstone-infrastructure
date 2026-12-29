'use strict';

// Preserve exact public image scan/manifest bytes; never archive Docker auth,
// expanded runtime configuration or credentials. No cleanup or overwrite.
const fs=require('node:fs');
const path=require('node:path');
const {createHash}=require('node:crypto');
const jobs=require('./job-policy');
const sha=b=>'sha256:'+createHash('sha256').update(b).digest('hex');
function check(ok,code){if(!ok)throw new Error(code);}
function parse(bytes){try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{throw Error('INVALID_ARCHIVED_SCAN_JSON');}}
function verifyArchivedScan(raw,expected){
    check(Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=33554432,'INVALID_ARCHIVED_SCAN_BYTES');
    check(expected&&sha(raw)===expected.reportDigest,'ARCHIVED_SCAN_DIGEST_MISMATCH');
    const report=parse(raw);
    check(report.SchemaVersion===2&&report.ArtifactType==='container_image'&&
        report.ArtifactName===expected.image&&report.Metadata?.ImageID===expected.imageId,'ARCHIVED_SCAN_IDENTITY_MISMATCH');
    check(Array.isArray(report.Results)&&report.Results.length>0&&report.Results.every(r=>
        r&&typeof r.Target==='string'&&r.Target.length>0&&(r.Vulnerabilities===undefined||
            (Array.isArray(r.Vulnerabilities)&&r.Vulnerabilities.length===0))),'ARCHIVED_SCAN_FINDINGS_REJECTED');
    return {reportDigest:expected.reportDigest,imageId:expected.imageId,findings:0,rawBytesVerified:true};
}
function directory(env,root,scanOnly=false){
    const valid=scanOnly ? jobs.validScanBuildUrl : jobs.validBuildUrl;
    check(valid(env.BUILD_URL,env.JOB_NAME,env.BUILD_NUMBER),'INVALID_SCAN_ARCHIVE_CONTEXT');
    check(path.isAbsolute(root)&&fs.realpathSync(root)===root,'UNSAFE_SCAN_ARCHIVE_ROOT');
    let current=root;
    for(const name of ['ci-evidence',env.BUILD_NUMBER]){
        current=path.join(current,name);
        if(!fs.existsSync(current))fs.mkdirSync(current,{mode:0o700});
        const s=fs.lstatSync(current);
        check(s.isDirectory()&&!s.isSymbolicLink()&&fs.realpathSync(current)===current&&
            s.uid===process.getuid()&&(s.mode&0o077)===0,'UNSAFE_SCAN_ARCHIVE_DIRECTORY');
    }
    return current;
}
function writeNew(file,raw){
    try{fs.writeFileSync(file,raw,{flag:'wx',mode:0o600});}
    catch(e){if(e.code==='EEXIST')throw Error('SCAN_ARCHIVE_ALREADY_EXISTS');throw e;}
}
function recordScan(service,raw,summary,env,root=process.cwd()){
    check(['backend','frontend'].includes(service),'INVALID_SCAN_ARCHIVE_SERVICE');
    verifyArchivedScan(raw,summary);
    const dir=directory(env,root,true);writeNew(path.join(dir,service+'.trivy.json'),raw);
    return {service,reportDigest:summary.reportDigest,exactBytesRetained:true};
}
function recordManifests(env,root=process.cwd()){
    const release=parse(fs.readFileSync(path.join(root,'release-images.json')));
    check(release.jobName===env.JOB_NAME&&release.buildNumber===env.BUILD_NUMBER,'MANIFEST_ARCHIVE_BUILD_MISMATCH');
    const dir=directory(env,root);
    for(const name of ['backend','frontend']){
        const raw=fs.readFileSync(path.join(env.DOCKER_CONFIG,name+'.json'));
        check(raw.length>0&&raw.length<=1048576&&sha(raw)===release.images?.[name]?.digest,'MANIFEST_ARCHIVE_DIGEST_MISMATCH');
        writeNew(path.join(dir,name+'.manifest.json'),raw);
    }
}
function attestArtifactBytes(releaseBytes,bindingBytes){
    check(Buffer.isBuffer(releaseBytes)&&Buffer.isBuffer(bindingBytes)&&releaseBytes.length>0&&
        bindingBytes.length>0&&releaseBytes.length<=1048576&&bindingBytes.length<=1048576,'INVALID_ATTESTATION_BYTES');
    const releaseHash=sha(releaseBytes).slice(7),binding=parse(bindingBytes);
    check(binding.releaseSha256===releaseHash,'ATTESTATION_RELEASE_MISMATCH');
    return {releaseSha256:releaseHash,bindingSha256:sha(bindingBytes).slice(7)};
}
module.exports=Object.freeze({verifyArchivedScan,recordScan,recordManifests,attestArtifactBytes});
if(require.main===module){
    try{
        check(process.argv.length===3&&['manifests','attest'].includes(process.argv[2]),'INVALID_SCAN_ARCHIVE_ARGUMENT');
        if(process.argv[2]==='manifests')recordManifests(process.env);
        else{
            const result=attestArtifactBytes(fs.readFileSync('release-images.json'),fs.readFileSync('scan-binding.json'));
            console.log('RELEASE_BYTES_SHA256='+result.releaseSha256);
            console.log('SCAN_BINDING_BYTES_SHA256='+result.bindingSha256);
        }
    }
    catch(e){console.error(/^[A-Z_]+$/.test(e.message)?e.message:'SCAN_ARCHIVE_FAILED');process.exitCode=1;}
}
