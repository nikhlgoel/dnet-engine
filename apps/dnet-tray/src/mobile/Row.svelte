<script lang="ts">
  /** A settings row that looks like what it is, something to press: its icon, its name, where it stands, and a way in. */
  import Icon, { type IconName } from '../components/Icon.svelte';

  let { icon, title, say, danger = false, onclick }: { icon: IconName; title: string; say: string; danger?: boolean; onclick: () => void } = $props();

  const id = $props.id();
</script>

<li>
  <button class="row" class:danger aria-label={title} aria-describedby={id} {onclick}>
    <span class="tile"><Icon name={icon} size={20} /></span>
    <span class="text"><b>{title}</b><span {id}>{say}</span></span>
    <span class="go"><Icon name="next" size={18} /></span>
  </button>
</li>
