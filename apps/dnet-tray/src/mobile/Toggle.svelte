<script lang="ts">
  let { title, help = '', checked, onchange }: { title: string; help?: string; checked: boolean; onchange: (on: boolean) => void } = $props();
  const uid = $props.id();
</script>

<div class="item">
  <label class="text" for={uid}><b>{title}</b>{#if help}<span>{help}</span>{/if}</label>
  <input id={uid} type="checkbox" role="switch" class="toggle" {checked} onchange={(e) => onchange(e.currentTarget.checked)} />
</div>
