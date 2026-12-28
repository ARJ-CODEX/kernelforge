import test from 'node:test'; import assert from 'node:assert';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { createRequire } from 'node:module'; const require=createRequire(import.meta.url);
const core=require('../core.js'), engine=require('../engine.js');
test('backup boot files are not phantom kernels',()=>{
 for(const n of ['initrd.img-6.8.0-45-generic.bak','vmlinuz-6.8.0-45-generic.old','config-6.8.0-45-generic.dpkg-old','vmlinuz-6.8.0-45-generic~'])
  assert.equal(core.classifyBootFile(n).version,null,n);
 assert.equal(core.classifyBootFile('initrd.img-6.8.0-45-generic').version,'6.8.0-45-generic');
});
test('sysctl.d precedence usr/lib<run<etc with masking',async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'kf-'));
 for(const d of ['etc/sysctl.d','run/sysctl.d','usr/lib/sysctl.d','proc/sys/vm']) fs.mkdirSync(path.join(root,d),{recursive:true});
 fs.writeFileSync(path.join(root,'proc/sys/vm/swappiness'),'60');
 fs.writeFileSync(path.join(root,'usr/lib/sysctl.d/10-a.conf'),'vm.swappiness=10\n');
 fs.writeFileSync(path.join(root,'run/sysctl.d/10-a.conf'),'vm.swappiness=20\n');
 fs.writeFileSync(path.join(root,'etc/sysctl.d/20-b.conf'),'vm.swappiness=30\n');
 const rows=await engine.sysctlValues({etcDir:path.join(root,'etc'),sysctlRoot:path.join(root,'proc/sys')});
 const r=rows.find(x=>x.key==='vm.swappiness'); assert.equal(r.persistentValue,'30');
 fs.rmSync(path.join(root,'etc/sysctl.d/20-b.conf'));
 const rows2=await engine.sysctlValues({etcDir:path.join(root,'etc'),sysctlRoot:path.join(root,'proc/sys')});
 assert.equal(rows2.find(x=>x.key==='vm.swappiness').persistentValue,'20');
});
test('electron not EOL 35',()=>{const p=JSON.parse(fs.readFileSync(new URL('../package.json',import.meta.url)));assert.ok(!/^\^?3[0-5]\./.test(p.devDependencies.electron),p.devDependencies.electron);});
