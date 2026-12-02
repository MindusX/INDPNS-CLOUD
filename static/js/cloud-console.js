/* INDPNS Cloud Console: améliorations progressives. */
(function(){
  var sb=document.getElementById('cloud-sidebar'),mb=document.getElementById('cloud-menu'),q=document.getElementById('cloud-search');
  if(mb&&sb){mb.addEventListener('click',function(){sb.classList.toggle('open');});}
  if(q){
    document.addEventListener('keydown',function(e){var t=(document.activeElement||{}).tagName;if(e.key==='/'&&t!=='INPUT'&&t!=='TEXTAREA'&&t!=='SELECT'){e.preventDefault();q.focus();}});
    q.addEventListener('input',function(){var v=q.value.trim().toLowerCase();document.querySelectorAll('.sidebar .nav-link').forEach(function(a){a.style.display=(!v||a.textContent.toLowerCase().indexOf(v)>-1)?'':'none';});});
  }
})();
