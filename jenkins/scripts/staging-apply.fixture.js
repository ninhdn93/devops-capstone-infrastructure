'use strict';
// Synthetic release/targets only; never use this to issue live authority.
const {fixture:prodFixture}=require('./prod-apply.fixture');
const {planStagingRelease}=require('./staging-profile');
function fixture(now,id){
    const f=prodFixture(now,'AUTH-PROD-DEPLOY-SYNTHETIC'),t=JSON.parse(f.bundle.templateBytes);
    const backend=t.items.find(o=>o.kind==='Deployment'&&o.metadata.name==='backend').spec.template.spec.containers[0];
    backend.env=['DATABASE_HOST','DATABASE_PORT','DATABASE_NAME','DATABASE_USER','DATABASE_PASSWORD'].map(key=>
        ({name:key,valueFrom:{secretKeyRef:{name:'capstone-prod-database',key}}}));
    f.bundle.templateBytes=Buffer.from(JSON.stringify(t));
    f.plan=planStagingRelease(f.bundle,now);
    const {stagingEvidenceSha256,...context}=f.context;
    f.context={...context,authorizationId:id,manifestSha256:f.plan.manifestSha256};
    // Keep deliberately synthetic UUIDs, even though the planner pins a real
    // target for future observation. Mock fixtures do not authorize that target.
    f.document={schemaVersion:1,environment:'STAGING',decision:'APPROVED',
        issuedAt:new Date(now-1000).toISOString(),expiresAt:new Date(now+899000).toISOString(),
        context:f.context,reviews:{registry:'VERIFIED',rawScan:'VERIFIED',infrastructure:'VERIFIED',backupRestore:'VERIFIED'}};
    return f;
}
module.exports={fixture};
