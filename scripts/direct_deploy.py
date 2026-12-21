#!/usr/bin/env python3
"""Build in tenant-controlled Docker, sign locally, and stage a Verda SNP boot.

Only public configuration/artifacts enter Docker or the rental. Publisher and
issuer private keys stay local. Prepare leaves boot links unchanged; activate
stages a one-shot candidate without shutting down the instance.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'providers/direct'))
from axiom_direct.cli import private_key,write_json,measure
from axiom_direct.models import validate_sources
from axiom_direct.release import (
    CLIENT_CONFIG_DOMAIN,
    MANIFEST_DOMAIN,
    POLICY_DOMAIN,
    policy_expiration,
    verify_client_config,
    verify_release,
)
from axiom_direct.strict import canonical,hex_bytes,origin,require,sha256,sign_document,signed_payload

FIRMWARE='fea1855b6c983324246e6d3fb6642be200c0a38fd17b94884a45130ffb0b3a81'
BASE='docker.io/library/ubuntu@sha256:6a06111c3b0a8600feadb270aec771dc239bf407b25625f93f44ab00e11f4d3c'
BUILDER='axiom-direct-trusted-builder:workload'
WORKER_BUILDER='axiom-direct-worker-builder:workload'
SSH_OPTIONS=['-o','BatchMode=yes','-o','ConnectTimeout=15']


def run(command,log=None,cwd=None):
    if log:
        with log.open('w') as stream:
            subprocess.run(command,check=True,cwd=cwd,stdout=stream,stderr=subprocess.STDOUT)
        return ''
    return subprocess.check_output(command,text=True,cwd=cwd).strip()


def remote(host,args,log=None):
    return run(['ssh',*SSH_OPTIONS,host,shlex.join(args)],log)


def put(host,source,destination):
    if Path(source).stat().st_size>=32*1024**2:
        # Compressed filesystem blocks are often smaller than rsync's default
        # for a multi-GB image. Keep the basis intact until the atomic rename,
        # including when a changed prefix shifts later blocks forward.
        subprocess.run(['rsync','-a','--partial-dir=.axiom-transfer','--no-whole-file','--block-size=8192','--stats',
            '-e',shlex.join(['ssh',*SSH_OPTIONS]),str(source),host+':'+destination],check=True)
    else:
        subprocess.run(['scp','-q',*SSH_OPTIONS,str(source),host+':'+destination],check=True)


def get(host,source,destination):
    subprocess.run(['scp','-q',*SSH_OPTIONS,host+':'+source,str(destination)],check=True)


def file_sha(path):
    with Path(path).open('rb') as stream: return hashlib.file_digest(stream,'sha256').hexdigest()


def build_image(tag,log,target=None,profile="legacy"):
    command=['docker','build','--platform','linux/amd64','--file','deploy/direct/trusted-builder.Dockerfile']
    jobs=os.environ.get('AXIOM_NATIVE_BUILD_JOBS','2')
    require(jobs.isascii() and jobs.isdigit() and 1<=int(jobs)<=16,'native build jobs must be 1–16')
    command+=['--build-arg','AXIOM_BUILD_JOBS='+jobs,'--build-arg','AXIOM_PROFILE='+profile]
    if target is None:
        artifacts=ROOT/'artifacts/models'
        artifacts.mkdir(parents=True,exist_ok=True)
        if profile=='legacy':
            run([sys.executable,str(ROOT/'scripts/fetch_model.py'),'--output',str(artifacts/'uncensored.safetensors')],cwd=ROOT)
            # The ignored artifact-output directory contributes only this public
            # verified file; .dockerignore excludes other artifacts and host state.
    # Keep each stage as an image: legacy Docker cannot recover the Rust
    # stage's cache from a final multi-stage image alone (including on import).
    for cache in dict.fromkeys((tag,WORKER_BUILDER,BUILDER)):
        if subprocess.run(['docker','image','inspect',cache],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:
            command+=['--cache-from',cache]
    if target: command+=['--target',target]
    run(command+['--tag',tag,'.'],log,ROOT)


def source_digest():
    raw=subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z'],cwd=ROOT)
    rows=[]
    for name in sorted(set(raw.decode().split('\0'))-{''}):
        p=ROOT/name
        require(p.is_file() and not p.is_symlink(),'ordinary source files required')
        rows.append({'path':name,'bytes':p.stat().st_size,'sha256':file_sha(p)})
    return sha256(canonical(rows)),rows


def root_inputs(rows):
    # These files are excluded from the sealed root by the build recipe.
    # Everything else must be identical before reusing a locally signed root.
    allowed={'README.md','.dockerignore','deploy/direct/init','deploy/direct/build_boot.py',
        'scripts/direct_deploy.py','scripts/verda_instance.py','deploy/direct/verda.env.example',
        'crates/axiom-pool-client/examples/direct.rs'}
    return [row for row in rows if row['path'] not in allowed and not row['path'].startswith(('docs/','providers/direct/tests/'))]


def sync(host):
    subprocess.run(['rsync','-az','-e',shlex.join(['ssh',*SSH_OPTIONS]),'--delete','--exclude=.git','--exclude=target','--exclude=out','--exclude=.local',
        '--exclude=.venv','--exclude=__pycache__','--exclude=.pytest_cache','--exclude=.env','--exclude=.env.*',
        '--exclude=*.pem','--exclude=*.key','--exclude=*.hex',str(ROOT)+'/',host+':/opt/axiom-src/'],check=True)


def parse_additional_controllers(values):
    # ORIGIN=ISSUER_PUBLIC_KEY_HEX. Each extra account controller registers the
    # boot and settles only grants it issued; the primary alone sets liveness.
    result=[]
    for value in values:
        controller,sep,key=value.partition('=')
        require(sep=='=','additional controller must be ORIGIN=ISSUER_KEY'); origin(controller); hex_bytes(key,32)
        result.append({'origin':controller,'issuer_key':key})
    require(len(result)<=3,'at most three additional controllers')
    return result


def worker_config(cfg,build,deployment,sequence):
    controller=cfg.get('controller_origin',cfg['origin'])
    return {'provider':'direct','listen':'127.0.0.1:8005','public_origin':cfg['origin'],'controller_origin':controller,
        'account_controller':controller!=cfg['origin'],
        'issuer':controller,'issuer_key':cfg['issuer_key'],
        'additional_controllers':cfg.get('additional_controllers',[]),'worker_id':cfg['worker_id'],
        'model_root':'/models','model_manifest_file':'/opt/axiom/models.json','deployment_digest':deployment,
        'encryption_key_file':'','identity_key_file':'','boot_state_file':'/run/axiom-state/worker.boot',
        'attestation_socket':'/run/axiom-state/unused.sock','policy_file':'/run/axiom-host/var/lib/axiom-release/policy.json',
        'workload_manifest_file':'/run/axiom-release/release.json',
        'verifier':{'binary':'/usr/local/bin/axiom-direct-verify','binary_sha256':build['verifier_sha256'],
            'publisher_key':cfg['publisher_key'],'minimum_policy_sequence':sequence},
        'evidence_binary':'/usr/local/bin/axiom-direct-evidence','evidence_binary_sha256':build['collector_sha256'],
        'image_origin':'http://127.0.0.1:8080','fixture':False,
        **({'video_origin':'http://127.0.0.1:8081'} if build.get('capabilities')==['image','video'] else
           {'llm_origin':'http://127.0.0.1:10101','llm_model':'Qwen3.8-27B-Uncensored'})}


def public_boot_inputs(host,profile="legacy"):
    # Untrusted layout inputs never supply code, trust roots, or expected quotes.
    facts=json.loads(remote(host,['python3','-c',
        "import json,os,pathlib,subprocess; d={x['field'].rstrip(':'):x['data'] for x in json.loads(subprocess.check_output(['lscpu','-J']))['lscpu']}; f,m,s=[int(d[k]) for k in ('CPU family','Model','Stepping')]; c=pathlib.Path('/proc/cmdline').read_text().strip(); print(json.dumps({'vcpus':os.cpu_count(),'vcpu_sig':((f-15)<<20 if f>=15 else 0)|((m>>4)<<16)|(min(f,15)<<8)|((m&15)<<4)|s,'command_line':c.removeprefix('initrd=initrd ')}))"]))
    require(facts['vcpu_sig']==0xb00f00 and (1<=facts['vcpus']<=360 if profile=='media' else facts['vcpus']==30),
            'unsupported Turin boot geometry')
    require(re.fullmatch(r'console=ttyS0 root=UUID=[0-9a-f-]{36} ro net.ifnames=0 biosdevname=0 fsck.mode=auto fsck.repair=yes pci=realloc,nocrs',facts['command_line']),
        'target command line is outside the qualified profile')
    stock = remote(host,['sha256sum','/boot/vmlinuz-7.0.0-38-generic','/boot/initrd.img-7.0.0-38-generic']).splitlines()
    require(len(stock)==2,'target stock hashes required')
    stock_hashes=[line.split()[0] for line in stock]
    for digest in stock_hashes: hex_bytes(digest,32)
    return {**facts,'stock_kernel_sha256':stock_hashes[0], 'stock_initrd_sha256':stock_hashes[1], 'guest_features':1,'kernel_version':'7.0.0-38-generic','boot_partition':'/dev/vda13',
        'stock_kernel':'/boot/vmlinuz-7.0.0-38-generic','stock_initrd':'/boot/initrd.img-7.0.0-38-generic'}


def prepare(args,state):
    require(args.origin is not None,'HTTPS logical origin required'); origin(args.origin)
    require(args.generation is not None and args.policy_sequence is not None,'explicit generation and policy sequence required')
    require(1<=args.generation and 1<=args.policy_sequence,'release/policy limits')
    policy_expiration(int(time.time()),args.policy_lifetime)
    keys=state/'keys'
    if not (keys/'authority.json').exists():
        run([sys.executable,'-m','axiom_direct.cli','keygen','--directory',str(keys)],cwd=ROOT/'providers/direct')
    authority=json.loads((keys/'authority.json').read_text()); publisher=private_key(keys/'publisher.pem')
    require(publisher.public_key().public_bytes_raw().hex()==authority['publisher_key'],'local publisher identity mismatch')
    previous=json.loads((state/'build-config.json').read_text()) if (state/'build-config.json').exists() else {}
    require(args.generation>=previous.get('generation',1),'release generation rollback')
    revoked=set(args.revoke_deployment)
    for old in [state/'release.json',*(state/'prior-candidate-metadata').glob('**/release.json'),
            *(state/'candidates').glob('*/release.json')]:
        if old.exists():
            _,raw=signed_payload(json.loads(old.read_text()),authority['publisher_key'],MANIFEST_DOMAIN)
            revoked.add(sha256(raw))
    for old_policy in [state/'policy.json',*(state/'prior-candidate-metadata').glob('**/policy.json'),
            *(state/'candidates').glob('*/policy.json')]:
        if old_policy.exists():
            old,_=signed_payload(json.loads(old_policy.read_text()),authority['publisher_key'],POLICY_DOMAIN)
            require(args.policy_sequence>old['sequence'],
                'new preparation requires a higher sequence than all previously signed policies')
            revoked.update(old['revoked_deployments'])
    for value in revoked: hex_bytes(value,32)
    cfg={**authority,'origin':args.origin,'worker_id':previous.get('worker_id',secrets.token_hex(16)),'generation':args.generation}
    if args.profile!='legacy': cfg['profile']=args.profile
    if getattr(args,'controller_origin',None):
        origin(args.controller_origin)
        require(args.controller_origin!=args.origin,'account controller must have a separate HTTPS origin')
        cfg['controller_origin']=args.controller_origin
    extra=parse_additional_controllers(getattr(args,'additional_controller',None) or [])
    if extra:
        require(cfg.get('controller_origin') is not None,'additional controllers require --controller-origin')
        origins=[args.origin,cfg['controller_origin'],*(c['origin'] for c in extra)]
        require(len(set(origins))==len(origins),'controller origins must be distinct from each other and the worker')
        cfg['additional_controllers']=extra
    write_json(state/'build-config.json',cfg)
    if args.boot_input_file:
        require(args.candidate is not None or args.no_upload,
            'saved boot geometry requires a signed candidate or an offline local build')
        inputs=json.loads(args.boot_input_file.read_text())
    else:
        inputs=public_boot_inputs(args.ssh,args.profile)
    facts={k:inputs[k] for k in ('vcpus','vcpu_sig','guest_features')}
    firmware=state/'OVMF.amdsev.fd'
    if not firmware.exists():
        require(args.ssh is not None and not args.no_upload,'offline builds require the independently pinned local firmware file')
        get(args.ssh,'/boot/OVMF.amdsev.fd',firmware)
    require(file_sha(firmware)==FIRMWARE,'firmware differs from independently published Verda build')
    digest,inventory=source_digest(); write_json(state/'source-inventory.json',{'sha256':digest,'files':inventory})
    recipe=file_sha(ROOT/'deploy/direct/trusted-builder.Dockerfile')
    if args.candidate:
        output=args.candidate.resolve(strict=True)
        require(output.parent==state/'candidates','local public candidate directory required')
        manifest,raw=signed_payload(json.loads((output/'release.json').read_text()),authority['publisher_key'],MANIFEST_DOMAIN)
        require(manifest.get('build',{}).get('kind')=='local-oci','only a tenant-built, locally signed root may be resumed')
        prior=json.loads((output/'source-inventory.json').read_text())
        require(prior['sha256']==sha256(canonical(prior['files']))==manifest['source_sha256']
            and root_inputs(prior['files'])==root_inputs(inventory),'root inputs changed; build a fresh root')
        require(manifest['generation']==args.generation and manifest['worker_id']==cfg['worker_id']
            and manifest['build']['recipe_sha256']==recipe,
            'resumed release identity/recipe changed')
        if not args.retarget_media:
            require(all(manifest['boot'][key]==facts[key] for key in facts),'resumed CPU geometry changed')
            require(json.loads((output/'boot-input.json').read_text())==inputs,'target geometry/layout changed')
        old_worker=json.loads((output/'worker.json').read_text())
        require(old_worker['issuer_key']==authority['issuer_key'] and old_worker['verifier']['publisher_key']==authority['publisher_key'],
            'resumed authority changed')
        build=json.loads((output/'build.json').read_text())
        require(build['rootfs']==manifest['rootfs'] and build['model_manifest']==manifest['model_manifest'],
            'resumed root/model differs from signed release')
        # The root contains only the immutable authority. Origin and worker
        # configuration are measured initramfs inputs, so a publisher-approved
        # origin revision does not require resealing identical root bytes.
        if args.retarget_media:
            require(manifest.get('capabilities')==['image','video'], 'sealed media release required')
            previous_root=output
            output=state/'candidates'/f'g{args.generation}-s{args.policy_sequence}-{secrets.token_hex(4)}'
            output.mkdir(mode=0o700)
            for name in ('root.squashfs','root.verity'):
                os.link(previous_root/name,output/name)
            for name in ('build.json','source-inventory.json'):
                shutil.copy2(previous_root/name,output/name)
            write_json(output/'boot-input.json',inputs)
        if args.retarget_media or manifest['origin']!=cfg['origin']:
            manifest={**manifest,'origin':cfg['origin'],'boot':{**manifest['boot'],**facts}}
            raw=canonical(manifest)
            write_json(output/'release-input.json',manifest)
            write_json(output/'release.json',sign_document(manifest,publisher,MANIFEST_DOMAIN))
        deployment=sha256(raw)
        image_id='sha256:'+manifest['build']['builder_image_sha256']
        print('Resuming the locally signed root; sealed runtime inputs are unchanged.',flush=True)
    else:
        print('Building the trusted Linux image locally. No rental filesystem is an input.',flush=True)
        suffix='-media' if args.profile=='media' else ''
        build_image(WORKER_BUILDER+suffix,state/'worker-local-build.log','worker',args.profile)
        build_image(BUILDER+suffix,state/'trusted-build.log',profile=args.profile)
        image=json.loads(run(['docker','image','inspect',BUILDER+suffix]))[0]
        require(image['Architecture']=='amd64' and image['Os']=='linux','AMD64 Linux builder required')
        image_id=image['Id']
        output=state/'candidates'/f'g{args.generation}-s{args.policy_sequence}-{secrets.token_hex(4)}'
        output.mkdir(parents=True,mode=0o700)
        write_json(output/'boot-input.json',inputs)
        write_json(output/'source-inventory.json',{'sha256':digest,'files':inventory})
    require(re.fullmatch('sha256:[0-9a-f]{64}',image_id),'immutable builder image ID required')
    container='axiom-direct-build-'+secrets.token_hex(6)
    storage=[] if args.builder_storage=='container' else [
        '--mount','type=bind,source='+str(output)+',target=/var/lib/axiom-release']
    # Container-owned output also works with a remote Docker engine: the
    # builder never needs access to local paths or private signing keys.
    run(['docker','run','--detach','--platform','linux/amd64','--name',container,*storage,image_id])
    try:
        run(['docker','cp',str(state/'build-config.json'),container+':/config/build-config.json'])
        run(['docker','cp',str(output/'boot-input.json'),container+':/config/boot-input.json'])
        run(['docker','cp',str(firmware),container+':/boot/OVMF.amdsev.fd'])
        if args.candidate:
            run(['docker','cp',str(keys/'authority.json'),container+':/opt/axiom/authority.json'])
            for name in ('init','build_boot.py'):
                run(['docker','cp',str(ROOT/'deploy/direct'/name),container+':/opt/axiom-src/deploy/direct/'+name])
        else:
            print('Sealing the local read-only guest and verity tree.',flush=True)
            run(['docker','exec',container,'python3','/opt/axiom-src/deploy/direct/build_guest.py',
                '/config/build-config.json'],state/'guest-build.log')
            if args.builder_storage=='container':
                for name in ('build.json','root.squashfs','root.verity'):
                    run(['docker','cp',container+':/var/lib/axiom-release/'+name,str(output/name)])
            build=json.loads((output/'build.json').read_text())
            require(build['firmware_sha256']==FIRMWARE,'sealed firmware pin differs')
            manifest={'schema':MANIFEST_DOMAIN,'generation':args.generation,'worker_id':cfg['worker_id'],'origin':args.origin,
                'capabilities':build['capabilities'],
                'model_manifest':build['model_manifest'],'rootfs':build['rootfs'],'source_sha256':digest,
                'engine_config_sha256':build['engine_config_sha256'],
                'build':{'kind':'local-oci','base_image':BASE,'builder_image_sha256':image_id.removeprefix('sha256:'),
                    'recipe_sha256':recipe},
                'boot':{'firmware_sha256':FIRMWARE,'kernel_sha256':build['kernel_sha256'],**facts}}
            deployment=sha256(canonical(manifest))
            write_json(output/'release-input.json',manifest)
            write_json(output/'release.json',sign_document(manifest,publisher,MANIFEST_DOMAIN))
        write_json(output/'worker.json',worker_config(cfg,build,deployment,args.policy_sequence))
        if args.builder_storage=='container':
            for name in ('build.json','release.json','worker.json'):
                run(['docker','cp',str(output/name),container+':/var/lib/axiom-release/'+name])
        print('Building the measured verity initramfs in the local trusted builder.',flush=True)
        run(['docker','exec',container,'/opt/axiom/attestation/bin/python',
            '/opt/axiom-src/deploy/direct/build_boot.py','/var/lib/axiom-release'],state/'boot-build.log')
        if args.builder_storage=='container':
            run(['docker','cp',container+':/var/lib/axiom-release/boot.json',str(output/'boot.json')])
        boot=json.loads((output/'boot.json').read_text())
        require(all(boot[k]==facts[k] for k in facts) and boot['command_line']==inputs['command_line'],'boot geometry changed')
        for name in ('kernel','initrd'):
            require(Path(boot[name+'_path']).parent==Path('/boot') and Path(boot[name+'_path']).name.startswith('axiom-'),
                'candidate boot path required')
            run(['docker','cp',container+':'+boot[name+'_path'],str(output/name)])
            require(file_sha(output/name)==boot[name+'_sha256'],'local boot artifact digest differs')
    finally:
        subprocess.run(['docker','rm','--force',container],check=True,stdout=subprocess.DEVNULL)
    require(source_digest()[0]==digest,'source changed during trusted build; prepare a fresh release')
    for name,field in [('root.squashfs','image_sha256'),('root.verity','verity_sha256')]:
        require(file_sha(output/name)==build[field],'sealed image digest differs')
    print('Independently recomputing SNP launch measurement on this machine.',flush=True)
    expected=measure(firmware,output/'kernel',output/'initrd',boot['command_line'],**facts)
    measured={'measurement':expected,**facts,'firmware_sha256':FIRMWARE,'kernel_sha256':build['kernel_sha256'],
        'initrd_sha256':boot['initrd_sha256'],'command_line_sha256':sha256(boot['command_line'].encode())}
    write_json(output/'measurement.json',measured)
    write_json(output/'boot-source-inventory.json',{'sha256':digest,'files':inventory})
    receipt={'schema':'axiom-direct-boot-build-v1','deployment_digest':deployment,
        'root_source_sha256':manifest['source_sha256'],'boot_source_sha256':digest,'builder_image':image_id,
        **measured,'boot_files':{name:file_sha(ROOT/'deploy/direct'/name) for name in ('init','build_boot.py')}}
    write_json(output/'boot-build-receipt.json',sign_document(receipt,publisher,receipt['schema']))
    now=int(time.time()); roots=json.loads((ROOT/'deploy/direct/vendor-roots.json').read_text())
    policy={'schema':POLICY_DOMAIN,'sequence':args.policy_sequence,'issued_at':now,'expires_at':policy_expiration(now,args.policy_lifetime),
        'minimum_generation':args.generation,'releases':[{'deployment_digest':deployment,'measurement':expected}],
        'revoked_deployments':sorted(revoked-{deployment}),**roots}
    write_json(output/'policy.json',sign_document(policy,publisher,POLICY_DOMAIN))
    worker={'deployment_digest':deployment,'worker_id':cfg['worker_id'],'logical_origin':cfg['origin'],
        'model_manifest':build['model_manifest']}
    verify_release(json.loads((output/'release.json').read_text()),json.loads((output/'policy.json').read_text()),
        authority['publisher_key'],worker,now,args.policy_sequence)
    for name in ('build.json','release-input.json','release.json','worker.json','boot.json','measurement.json','policy.json','kernel','initrd','boot-build-receipt.json'):
        shutil.copyfile(output/name,state/name)
    write_json(state/'candidate.json',{'directory':str(output),'deployment_digest':deployment,'builder_image':image_id})
    if args.no_upload:
        client_configs(state,manifest,build,policy)
        print(json.dumps({'prepared':True,'uploaded':False,'boot_activated':False,
            'deployment_digest':deployment,'measurement':expected,'origin':cfg['origin'],
            'policy_sequence':policy['sequence'],'candidate':str(output)}),flush=True)
    else:
        publish(args.ssh,state,output,model_sources=args.model_sources)


ACTIVATION_PYTHON = '/opt/axiom/attestation/bin/python'


def activate(host):
    try:
        remote(host, [ACTIVATION_PYTHON, '-I', '-c',
                      "import sys; sys.path.insert(0, '/opt/axiom'); import axiom_direct.cli, axiom_direct.release"])
    except subprocess.CalledProcessError as error:
        raise RuntimeError('missing activation runtime: run deploy/direct/prepare.sh activation-runtime first') from error
    return remote(host, [ACTIVATION_PYTHON, '/opt/axiom-src/deploy/direct/activate_boot.py'])


def publish(host,state,output,model_sources=None):
    keys=state/'keys'; authority=json.loads((keys/'authority.json').read_text())
    manifest,raw=signed_payload(json.loads((output/'release.json').read_text()),authority['publisher_key'],MANIFEST_DOMAIN)
    policy,_=signed_payload(json.loads((output/'policy.json').read_text()),authority['publisher_key'],POLICY_DOMAIN)
    build=json.loads((output/'build.json').read_text()); boot=json.loads((output/'boot.json').read_text())
    measured=json.loads((output/'measurement.json').read_text()); deployment=sha256(raw)
    print('Uploading public artifacts to Verda; boot links remain unchanged.',flush=True)
    sync(host); remote(host,['mkdir','-p','/var/lib/axiom-release','/opt/axiom/axiom_direct'])
    put(host,keys/'authority.json','/opt/axiom/authority.json')
    remote(host,['cp','-a','/opt/axiom-src/providers/direct/axiom_direct/.','/opt/axiom/axiom_direct/'])
    for name in ('root.squashfs','root.verity','build.json','release.json','worker.json','boot.json','measurement.json','policy.json'):
        put(host,output/name,'/var/lib/axiom-release/'+name)
    sources_path = model_sources if model_sources is not None else (state/'models.sources.json' if (state/'models.sources.json').is_file() else None)
    if sources_path is not None:
        sources_path = Path(sources_path).resolve(strict=True)
        validate_sources(json.loads(sources_path.read_text()))
        # Uploaded outside the sealed dm-verity root; runtime verifies every byte against /opt/axiom/models.json.
        put(host,sources_path,'/var/lib/axiom-release/models.sources.json')
    for name in ('kernel','initrd'): put(host,output/name,boot[name+'_path'])
    client_configs(state,manifest,build,policy,host)
    print(json.dumps({'prepared':True,'boot_activated':False,'deployment_digest':deployment,'measurement':measured['measurement'],
        'origin':manifest['origin'],'policy_expires_at':policy['expires_at'],'state':str(state),'candidate':str(output)}),flush=True)


def client_configs(state,manifest,build,policy,host=None):
    keys=state/'keys'; authority=json.loads((keys/'authority.json').read_text())
    local_tools=state/'tools'
    run(['cargo','build','--locked','-p','axiom-direct-verifier'],cwd=ROOT)
    import os
    target=Path(os.environ.get('CARGO_TARGET_DIR',ROOT/'target'))
    executable=target/'debug'/('axiom-direct-verify.exe' if os.name=='nt' else 'axiom-direct-verify')
    run([sys.executable,str(ROOT/'scripts/build_direct_tools.py'),'--python',sys.executable,'--output',str(local_tools),
         '--verifier-binary',str(executable)])
    caps=build.get('capabilities',['chat','image'])
    for operation in ['attest', *(name for name in ('chat','image') if name in caps)]:
        hostname=urlsplit(manifest['origin']).hostname
        connect_ip=None
        try:
            target_ip=str(ipaddress.ip_address(host.rpartition('@')[2])) if host else None
            if hostname!=target_ip: connect_ip=target_ip
        except ValueError: pass
        client={'origin':manifest['origin'],'transport_origin':None,'model_manifest':build['model_manifest'],
            'connect_ip':connect_ip,
            'issuer_key_file':str(keys/'issuer.pem'),'verifier':{'binary':str(local_tools/'axiom-direct-verify'),
                'binary_sha256':file_sha(local_tools/'axiom-direct-verify'),
                'publisher_key':authority['publisher_key'],'minimum_policy_sequence':policy['sequence']},
            'operation':operation,'prompt':None,'image_output':str(state/'verified-image.png') if operation=='image' else None}
        write_json(state/('client-'+operation+'.json'),client)
    if 'video' in caps:
        media={k:client[k] for k in ('origin','model_manifest','connect_ip','issuer_key_file','verifier')}
        write_json(state/'client-media.json',{**media,'chat':'chat' in caps,
            'image_generation':'image' in caps,'video_generation':True,
            **({'video_multi_aspect':True} if build.get('video_multi_aspect') is True else {}),
            **({'video_presets':build['video_presets']} if isinstance(build.get('video_presets'), list) and build['video_presets'] else {}),
            **({'reference_webp':True} if build.get('reference_webp') is True else {}),
            **({'binary_exchange':True} if build.get('binary_exchange') is True else {}),
            **({'image_quality_modes':True} if build.get('image_quality_modes') is True else {}),
            **({'image_ultra_enabled':True} if build.get('image_ultra_enabled') is True else {})})



def upload(args,state):
    candidate=json.loads((state/'candidate.json').read_text())
    output=Path(candidate['directory']).resolve(strict=True)
    require(output.parent==state/'candidates','local public candidate directory required')
    authority=json.loads((state/'keys/authority.json').read_text())
    manifest=json.loads((output/'release.json').read_text())
    value,raw=signed_payload(manifest,authority['publisher_key'],MANIFEST_DOMAIN)
    policy=json.loads((output/'policy.json').read_text())
    local,_=signed_payload(json.loads((state/'policy.json').read_text()),authority['publisher_key'],POLICY_DOMAIN)
    worker={'deployment_digest':sha256(raw),'worker_id':value['worker_id'],'logical_origin':value['origin'],
        'model_manifest':value['model_manifest']}
    _,_,accepted=verify_release(manifest,policy,authority['publisher_key'],worker,int(time.time()),local['sequence'])
    build=json.loads((output/'build.json').read_text()); boot=json.loads((output/'boot.json').read_text())
    measured=json.loads((output/'measurement.json').read_text())
    require(build['rootfs']==value['rootfs'] and build['model_manifest']==value['model_manifest'],'signed root/model differs')
    for name,field in [('root.squashfs','image_sha256'),('root.verity','verity_sha256')]:
        require(file_sha(output/name)==build[field],'local image transfer digest differs')
    for name in ('kernel','initrd'):
        require(file_sha(output/name)==boot[name+'_sha256']==measured[name+'_sha256'],'local boot artifact changed')
    require(file_sha(state/'OVMF.amdsev.fd')==FIRMWARE==value['boot']['firmware_sha256'],'firmware pin changed')
    facts={k:value['boot'][k] for k in ('vcpus','vcpu_sig','guest_features')}
    expected=measure(state/'OVMF.amdsev.fd',output/'kernel',output/'initrd',boot['command_line'],**facts)
    require(expected==measured['measurement'] and expected in accepted,'signed expected launch measurement differs')
    publish(args.ssh,state,output,model_sources=args.model_sources)


def sign_client_config(args, state):
    require(args.client_config_input is not None and args.client_config_output is not None
            and args.client_config_sequence is not None,
            'sign-client-config requires --client-config-input, --client-config-output and --client-config-sequence')
    keys = state / 'keys'
    authority = json.loads((keys / 'authority.json').read_text())
    spec = json.loads(args.client_config_input.read_text())
    now = int(time.time())
    expires_at = None if args.policy_lifetime == 0 else now + args.policy_lifetime
    payload = {
        'schema': CLIENT_CONFIG_DOMAIN,
        'sequence': args.client_config_sequence,
        'issued_at': now,
        'expires_at': expires_at,
        'origin': spec['origin'],
        **({'connect_ip': spec['connect_ip']} if spec.get('connect_ip') is not None else {}),
        'model_manifest': spec['model_manifest'],
        'minimum_policy_sequence': spec['minimum_policy_sequence'],
        'account_origin': spec['account_origin'],
        'account_issuer_key': spec['account_issuer_key'],
        **({'chat_price': spec['chat_price']} if spec.get('chat_price') is not None else {}),
        'image_price': spec['image_price'],
        **({'video_price': spec['video_price']} if spec.get('video_price') is not None else {}),
        'maximum_charge_microusd': spec['maximum_charge_microusd'],
        'chat': spec['chat'],
        'vision': spec['vision'],
        'tools': spec['tools'],
        'image_generation': spec['image_generation'],
        'video_generation': spec['video_generation'],
        **({'video_multi_aspect': spec['video_multi_aspect']} if 'video_multi_aspect' in spec else {}),
        **({'video_presets': spec['video_presets']} if spec.get('video_presets') else {}),
        **({'reference_webp': spec['reference_webp']} if 'reference_webp' in spec else {}),
        **({'binary_exchange': spec['binary_exchange']} if 'binary_exchange' in spec else {}),
        **({'image_quality_modes': spec['image_quality_modes']} if 'image_quality_modes' in spec else {}),
        **({'image_ultra_enabled': spec['image_ultra_enabled']} if 'image_ultra_enabled' in spec else {}),
    }
    doc = sign_document(payload, private_key(keys / 'publisher.pem'), CLIENT_CONFIG_DOMAIN)
    verify_client_config(doc, authority['publisher_key'], now, args.client_config_sequence)
    write_json(args.client_config_output, doc)
    print(json.dumps({
        'signed': True,
        'schema': CLIENT_CONFIG_DOMAIN,
        'sequence': args.client_config_sequence,
        'origin': payload['origin'],
        'model_manifest': payload['model_manifest'],
        'output': str(args.client_config_output),
    }), flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['prepare','upload','activate','status','sign-client-config'])
    parser.add_argument('--ssh')
    parser.add_argument('--state',type=Path,required=True)
    parser.add_argument('--known-hosts',type=Path,help='use a dedicated, already verified SSH host key file')
    parser.add_argument('--origin')
    parser.add_argument('--controller-origin',help='account controller HTTPS origin; uses service-issued grants and receipt settlement')
    parser.add_argument('--additional-controller',action='append',default=[],metavar='ORIGIN=ISSUER_KEY',
        help='further account controller (e.g. staging) sharing this GPU; repeatable, measured into the worker config')
    parser.add_argument('--profile',choices=('legacy','media'),default='legacy')
    parser.add_argument('--model-sources',type=Path,help='optional operator-private models.sources.json staged on host outside sealed rootfs')
    parser.add_argument('--generation',type=int)
    parser.add_argument('--policy-sequence',type=int)
    parser.add_argument('--policy-lifetime',type=int,default=0,help='seconds until expiry; 0 keeps approval until explicitly revoked (default)')
    parser.add_argument('--builder-storage',choices=['bind','container'],default='bind',
        help='container output supports a remote Docker engine without shared filesystem paths')
    parser.add_argument('--retarget-media',action='store_true',help='seal a new offline boot bundle for a reviewed target using a prior media root')
    parser.add_argument('--candidate',type=Path,help='resume a locally signed root after boot-only changes; all runtime inputs must match')
    parser.add_argument('--boot-input-file',type=Path,help='reuse reviewed target geometry when staging a signed candidate on a CPU-only VM')
    parser.add_argument('--no-upload',action='store_true',help='prepare and sign locally without contacting or changing a rental')
    parser.add_argument('--revoke-deployment',action='append',default=[])
    parser.add_argument('--client-config-input',type=Path,help='unsigned direct client config fields JSON to sign for /api/v1/pool/direct-config')
    parser.add_argument('--client-config-output',type=Path,help='destination path for signed axiom-direct-client-config-v1 document')
    parser.add_argument('--client-config-sequence',type=int,help='strictly increasing sequence for signed direct client config')
    args=parser.parse_args()
    require(not args.retarget_media or (args.profile=='media' and args.command=='prepare' and args.no_upload
            and args.candidate and args.boot_input_file), 'retargeting requires a separate offline media boot build')
    if args.known_hosts:
        known=args.known_hosts.resolve(strict=True)
        SSH_OPTIONS.extend(['-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(known)])
    require(not args.no_upload or args.command=='prepare','offline mode is only for preparation')
    if args.command=='sign-client-config':
        state=args.state.resolve()
        sign_client_config(args,state)
        return
    if args.ssh is not None:
        require(re.fullmatch(r'[A-Za-z0-9_-]+@[A-Za-z0-9.:-]+',args.ssh),'explicit SSH user/host required')
    else:
        require(args.no_upload and args.boot_input_file is not None,'an SSH target or offline mode with reviewed boot inputs is required')
    state=args.state.resolve(); state.mkdir(parents=True,exist_ok=True,mode=0o700)
    if args.command=='upload':
        upload(args,state)
    elif args.command=='status':
        print(remote(args.ssh,['python3','-c',"import pathlib; print(pathlib.Path('/var/lib/axiom-release/boot.json').read_text())"]))
    elif args.command=='activate':
        authority=json.loads((state/'keys/authority.json').read_text())
        manifest=json.loads((state/'release.json').read_text()); value,raw=signed_payload(manifest,authority['publisher_key'],MANIFEST_DOMAIN)
        verify_release(manifest,json.loads((state/'policy.json').read_text()),authority['publisher_key'],
            {'deployment_digest':sha256(raw),'worker_id':value['worker_id'],'logical_origin':value['origin'],
                'model_manifest':value['model_manifest']},int(time.time()),1)
        print(activate(args.ssh))
    else: prepare(args,state)


if __name__=='__main__': main()

