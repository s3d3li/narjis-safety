(function(){
  'use strict';
  // Production transport guard: the page may reach only the production Supabase project, on the reviewed routes.
  var ORIGIN='https://uzltfiihrikmlmylxoeu.supabase.co';
  if(window.location.protocol!=='https:')throw Error('PRODUCTION_HTTPS_REQUIRED');
  var transport=window.fetch.bind(window);
  var routes={
    '/auth/v1/token':['POST'],'/auth/v1/user':['GET'],'/auth/v1/logout':['POST'],
    '/rest/v1/safety_public_sections':['GET'],'/rest/v1/rpc/is_site_admin':['POST'],
    '/rest/v1/rpc/read_app_state':['POST'],'/rest/v1/rpc/save_app_state':['POST'],
    '/rest/v1/rpc/publish_safety_section':['POST'],
    '/rest/v1/rpc/redeem_viewer_code':['POST'],
    '/rest/v1/rpc/read_app_state_viewer':['POST'],
    '/rest/v1/rpc/viewer_session_status':['POST'],
    '/rest/v1/rpc/end_viewer_session':['POST'],
    '/rest/v1/rpc/issue_viewer_code':['POST'],
    '/rest/v1/rpc/list_viewer_codes':['POST'],
    '/rest/v1/rpc/revoke_viewer_code':['POST'],
    '/rest/v1/rpc/viewer_lock_status':['POST'],
    '/rest/v1/rpc/unlock_viewer_codes':['POST']
  };
  // Private state images (17): one file path per upload/download, and the viewer image function.
  var patterns=[[/^\/storage\/v1\/object\/safety-private\/state-images\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.jpg$/,['GET','POST']],
    [/^\/functions\/v1\/viewer-image$/,['POST']]];
  function allowed(path,method,search){
    if(routes[path])return routes[path].indexOf(method)>=0;
    // Image routes take no query string at all.
    return !search && patterns.some(function(p){return p[0].test(path)&&p[1].indexOf(method)>=0;});
  }
  function blocked(){throw Error('PRODUCTION_TRANSPORT_DENIED');}
  Object.defineProperty(window,'fetch',{configurable:false,writable:false,value:function(input,init){
    var url=new URL(typeof input==='string'||input instanceof URL?input:input.url,window.location.href);
    var method=(init&&init.method||input.method||'GET').toUpperCase();
    if(url.origin!==ORIGIN || url.username || url.password || !allowed(url.pathname,method,url.search))blocked();
    return transport(input,Object.assign({},init,{redirect:'error',credentials:'omit'}));
  }});
  ['XMLHttpRequest','WebSocket','EventSource','Worker','SharedWorker'].forEach(function(name){
    Object.defineProperty(window,name,{value:blocked,configurable:false,writable:false});
  });
  if(window.navigator){
    Object.defineProperty(window.navigator,'sendBeacon',{value:blocked,configurable:false});
    Object.defineProperty(window.navigator,'serviceWorker',{get:blocked,configurable:false});
  }
  Object.defineProperty(window,'NARJIS_PRODUCTION_TRANSPORT_READY',{value:true,writable:false,configurable:false});
})();
