/** Placeholder is a settings page whose settings arrive with a later card: it shows the YAML path and nothing to edit. */
export default function Placeholder({ title, path, arrives }: { title: string; path: string; arrives: string }) {
  return <section className="settings-block" aria-label={title}>
    <h2>{title}</h2>
    <p className="path-note">Config file: <code>{path}</code></p>
    <p>These settings arrive with the {arrives} card. Nothing is called and nothing is sent until then; the section in the config file is read, but not edited here.</p>
  </section>
}
