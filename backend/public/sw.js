/* Timbre virtual: service worker de avisos del administrador. */
self.addEventListener('push', event => {
  let message={title:'Timbre virtual',body:'Tienes una nueva llamada',url:'/admin.html',tag:'timbre'};
  try { if(event.data)message={...message,...event.data.json()}; }catch{}
  event.waitUntil(self.registration.showNotification(message.title,{
    body:message.body,tag:message.tag,data:{url:message.url||'/admin.html'},
    icon:'/favicon.ico'
  }));
});
self.addEventListener('notificationclick',event=>{
  event.notification.close();
  const url=new URL(event.notification.data?.url||'/admin.html',self.location.origin).href;
  event.waitUntil((async()=>{
    const windows=await clients.matchAll({type:'window',includeUncontrolled:true});
    for(const client of windows){if(client.url.startsWith(self.location.origin+'/admin') && 'focus' in client){return client.focus();}}
    return clients.openWindow(url);
  })());
});
