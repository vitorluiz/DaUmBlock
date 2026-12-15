/* Linux-specific behavior; the canonical ESP32 dashboard remains in web_ui.h. */
function applyLinuxUI(){
  document.title='DáUmBlock Linux — Proteção DNS';
  const dnsLabel=document.querySelector('.sb-ip-box > div > div');
  if(dnsLabel) dnsLabel.textContent='Servidor DNS (Porta '+gState.dnsPort+')';
  ['tab-dashboard','tab-privacy','cfg-guide'].forEach(id=>{
    const parent=document.getElementById(id);
    if(parent&&!parent.querySelector('[data-linux-status]')){
      const status=document.createElement('div');status.dataset.linuxStatus='';status.className='card';status.setAttribute('role','status');
      status.textContent=gState.dnsPort!==53?'DNS de teste na porta '+gState.dnsPort+'. Configure a porta 53 antes de alterar o DNS do roteador.':'Servidor DNS Linux ativo.';
      parent.prepend(status);
    }
  });
  const net=document.getElementById('cfg-net');
  if(net){
    net.innerHTML='<div class="card"><div class="card-title">Rede do servidor Linux</div><p class="card-sub">Configure IP, Ethernet e Wi-Fi no sistema operacional. Reserve um IP estável no DHCP do roteador. Este painel não altera a rede nem o SSH.</p></div>';
  }
  const sys=document.getElementById('cfg-sys');
  if(sys){
    sys.querySelectorAll('button').forEach(b=>{ if(b.textContent.includes('ESP32')||b.textContent.includes('Fábrica')) b.remove(); });
    sys.querySelectorAll('p').forEach(p=>{if(p.textContent.includes('BOOT'))p.textContent='Gerencie o serviço pelo systemd. O painel não reinicia nem restaura o sistema operacional.';});
  }
  document.querySelectorAll('.card-sub').forEach(el=>{
    if(el.textContent.includes('200 mil domínios')) el.textContent='Listas em hashes de 8 bytes, com filtro Bloom e consulta ao índice em disco.';
    if(el.textContent.includes('1,3 KB')) el.textContent='Histórico recente limitado a 512 consultas e estatísticas diárias de até 90 dias. A retenção não ultrapassa esses limites.';
    if(el.textContent.includes('Flash LittleFS')) el.textContent='Memória disponível do servidor, armazenamento e consultas criptografadas.';
  });
  const health=document.getElementById('sys-chip-title');
  if(health) health.textContent='Servidor Linux';
}
// Preserve the same DOM IDs while making settings platform-aware.
async function loadLinuxSettings(){
  const s=await api('/api/settings');
  const fields={'set-upmode':s.upstreamMode,'set-doh1':s.dohUrl1,'set-doh2':s.dohUrl2,'set-up1':s.upstream1,'set-up2':s.upstream2,'set-bmode':s.blockMode,'set-retention':s.retentionDays,'set-auser':s.adminUser};
  Object.entries(fields).forEach(([id,value])=>{const el=document.getElementById(id);if(el)el.value=String(value??'');});
  ['cache','ipv6'].forEach((key,i)=>{const el=document.getElementById('set-'+key);if(el)el.checked=!!s[i?'blockIPv6Ads':'cacheEnabled'];});
  toggleUpstreamModeUi();
}
window.addEventListener('DOMContentLoaded',()=>{
  const original=loadSettings;
  loadSettings=()=>gState.platform==='linux'?loadLinuxSettings():original();
  const copyOriginal=copyDnsIp;
  copyDnsIp=()=>{if(gState.platform==='linux'&&gState.dnsPort!==53){toast('A porta '+gState.dnsPort+' é para testes. Configure a porta 53 antes de usar no roteador.');return;}copyOriginal();};
  const pollOriginal=pollSyncStatus;
  pollSyncStatus=async()=>{
    if(gState.platform!=='linux')return pollOriginal();
    try{
      const s=await api('/api/sync/status');
      document.querySelectorAll('[data-linux-status]').forEach(el=>{
        const prefix=gState.dnsPort!==53?'DNS de teste na porta '+gState.dnsPort+'. ':'';
        el.textContent=prefix+(s.message||'Servidor DNS Linux ativo.');
        el.style.color=s.hadError?'var(--danger)':'';
      });
      if(s.running){gState.wasSyncing=true;clearTimeout(gState.syncTimer);gState.syncTimer=setTimeout(pollSyncStatus,3000);}
      else if(gState.wasSyncing){gState.wasSyncing=false;loadDashboard();if(gState.currentTab==='privacy')loadLists();}
    }catch(e){if(e.message!=='unauthorized')toast(e.message);}
  };
});
window.addEventListener('unhandledrejection',event=>{event.preventDefault();if(event.reason?.message!=='unauthorized')toast(event.reason?.message||'Falha na operação');});
