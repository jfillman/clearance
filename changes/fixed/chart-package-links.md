- Argo CD plugin, sources mode: a chart package is unpacked only inside its own folder. A package with a link that leads out
  of the folder is refused with `CMP-RENDER-SOURCES`. Links that stay
  inside the package work as before, up to 8 links in one path.
