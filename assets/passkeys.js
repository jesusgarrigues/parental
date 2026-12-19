(() => {
  'use strict';
  // Face ID / huella (WebAuthn). La sesión de un dispositivo vinculado se bloquea tras 5 minutos sin uso
  // y solo se abre verificando a la persona en el propio dispositivo; el candado lo impone el servidor.
  const make=(tag,text='',cls='')=>{const node=document.createElement(tag);node.textContent=text;if(cls)node.className=cls;return node;};
  const button=(label,fn,cls='')=>{const node=make('button',label,cls);node.type='button';node.onclick=fn;return node;};
  const toBuffer=text=>{const b=atob(text.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-text.length%4)%4));return Uint8Array.from(b,c=>c.charCodeAt(0)).buffer;};
  const toText=buffer=>btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  const supported=()=>!!(window.PublicKeyCredential&&navigator.credentials&&window.isSecureContext);
  const failure=error=>error&&error.name==='NotAllowedError'?'Face ID cancelado o no reconocido. Inténtalo de nuevo.':(error&&error.message)||'No se pudo usar Face ID';

  async function assertion(request){
    const options=await request('auth/passkey/options',{});
    const credential=await navigator.credentials.get({publicKey:{
      challenge:toBuffer(options.challenge),rpId:options.rpId,timeout:options.timeout,userVerification:'required',
      allowCredentials:(options.allowCredentials||[]).map(item=>({type:'public-key',id:toBuffer(item.id),transports:item.transports}))}});
    const response=credential.response;
    return request('auth/passkey/verify',{credential:{id:credential.id,rawId:toText(credential.rawId),type:credential.type,response:{
      clientDataJSON:toText(response.clientDataJSON),authenticatorData:toText(response.authenticatorData),signature:toText(response.signature),
      userHandle:response.userHandle?toText(response.userHandle):null}}});
  }

  // Pantalla de bloqueo: intenta Face ID nada más abrirse y deja un botón por si el navegador exige un toque.
  function unlock(root,account,options){
    root.replaceChildren(make('h2','Parental está bloqueado'),make('p','Hola, '+(account&&account.username||'')+'. Usa Face ID para entrar.'));
    const status=make('p','','authentik-feedback');status.setAttribute('role','status');
    let busy=false;
    const run=async()=>{
      if(busy)return;busy=true;face.disabled=true;status.textContent='';
      try{await assertion(options.request);await options.onUnlocked();}
      catch(error){status.textContent=failure(error);face.disabled=false;}
      finally{busy=false;}
    };
    const face=button('Desbloquear con Face ID',run,'primary');
    root.append(face,button('Entrar con contraseña',options.onPassword,'ghost'),status);
    if(!supported()){face.disabled=true;status.textContent='Este navegador no permite Face ID. Entra con tu contraseña.';return;}
    setTimeout(run,150);
  }

  async function profile(root,account,options){
    const panel=make('section','','identity-account');panel.append(make('h4','Face ID y huella'));root.append(panel);
    const status=make('p','','authentik-feedback');status.setAttribute('role','status');
    const render=async()=>{
      panel.replaceChildren(make('h4','Face ID y huella'));
      let list=[];
      try{list=(await options.request('me/passkeys')).passkeys||[];}catch(error){panel.append(make('p','No se pudo leer: '+error.message));return;}
      panel.append(make('p',list.length?'Parental se bloquea tras 5 minutos sin usarlo y solo se abre con tu cara o tu huella en un dispositivo registrado.':'Protege Parental con la cara o la huella: aunque otra persona coja el móvil desbloqueado, no podrá entrar.'));
      for(const item of list){
        const row=make('div','','identity-actions');row.append(make('span',item.label));
        row.append(button('Quitar',async()=>{
          const password=prompt('Confirma tu contraseña para quitar «'+item.label+'»');if(!password)return;
          try{await options.request('me/passkeys/delete',{id:item.id,password});await render();}catch(error){status.textContent=error.message;}
        },'ghost'));panel.append(row);
      }
      if(!supported()){panel.append(make('p','Este navegador no permite Face ID (hace falta HTTPS y un dispositivo compatible).'));panel.append(status);return;}
      panel.append(button(list.length?'Añadir este dispositivo':'Activar Face ID en este dispositivo',async()=>{
        const password=prompt('Confirma tu contraseña para activar Face ID');if(!password)return;
        status.textContent='';
        try{
          const created=await options.request('me/passkeys/options',{password});
          const credential=await navigator.credentials.create({publicKey:{
            rp:created.rp,user:{id:toBuffer(created.user.id),name:created.user.name,displayName:created.user.displayName},
            challenge:toBuffer(created.challenge),pubKeyCredParams:created.pubKeyCredParams,timeout:created.timeout,attestation:'none',
            authenticatorSelection:created.authenticatorSelection,
            excludeCredentials:(created.excludeCredentials||[]).map(item=>({type:'public-key',id:toBuffer(item.id),transports:item.transports}))}});
          const response=credential.response;
          const label=prompt('Nombre de este dispositivo','Mi dispositivo')||'Mi dispositivo';
          await options.request('me/passkeys/register',{label,credential:{id:credential.id,rawId:toText(credential.rawId),type:credential.type,response:{
            clientDataJSON:toText(response.clientDataJSON),attestationObject:toText(response.attestationObject),
            transports:response.getTransports?response.getTransports():[]}}});
          await render();status.textContent='Face ID activado.';
        }catch(error){status.textContent=failure(error);}
      },'primary'),status);
    };
    await render();
  }
  window.ParentalPasskeys={unlock,profile,supported};
})();
