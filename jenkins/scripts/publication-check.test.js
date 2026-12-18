'use strict';
const assert=require('node:assert/strict');
const {imageTag}=require('./job-policy');
const {checkAbsent}=require('./publication-check');
function suite(){
    const env={JOB_NAME:'capstone-ci-release',BUILD_NUMBER:'2',
        BUILD_URL:'https://ci/job/capstone-ci-release/2/',
        BACKEND_GIT_SHA:'a'.repeat(40),FRONTEND_GIT_SHA:'b'.repeat(40)};
    for(const service of ['backend','frontend'])env['GHCR_'+service.toUpperCase()+'_IMAGE']=
        imageTag(service,env[service.toUpperCase()+'_GIT_SHA'],env.JOB_NAME,env.BUILD_NUMBER);
    let count=0,calls=0;
    checkAbsent(env,(cmd,args,options)=>{
        assert.equal(cmd,'docker');assert.equal(options.shell,false);
        assert.ok(args[2].endsWith('-release-2'));calls++;
        return {status:1,stderr:'manifest unknown\n'};
    });
    assert.equal(calls,2);count++;
    for(const result of [
        {status:0,stdout:'{}'}, {status:1,stderr:'unauthorized'},
        {status:1,stderr:'connection refused'}, {status:1,stderr:'manifest unknown\nunauthorized'},
        {status:1,stderr:''}, {status:1,stderr:'rate limited'}, {status:2,stderr:'manifest unknown'},
        {status:1,stderr:'manifest unknown',error:new Error('timeout')}
    ]){assert.throws(()=>checkAbsent(env,()=>result));count++;}
    const changed={...env,GHCR_FRONTEND_IMAGE:'old-tag'};
    assert.throws(()=>checkAbsent(changed,()=>({status:1,stderr:'manifest unknown'})),/TAG_MISMATCH/);count++;
    assert.equal(imageTag('frontend','b'.repeat(40),'capstone-ci','2'),
        'ghcr.io/ninhdn93/capstone-frontend:'+'b'.repeat(40));count++;
    assert.notEqual(imageTag('frontend','b'.repeat(40),'capstone-ci-release','2'),
        imageTag('frontend','b'.repeat(40),'capstone-ci-release','3'));count++;
    assert.throws(()=>checkAbsent({...env,JOB_NAME:'capstone-ci-d33'},()=>{throw Error('Must not execute');}));count++;
    return count;
}
module.exports=suite;
if(require.main===module)console.log('Publication tests:',suite());
