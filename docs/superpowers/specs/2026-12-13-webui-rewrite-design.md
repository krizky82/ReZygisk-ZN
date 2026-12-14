# WebUI rewrite design

Date: 2026-12-13

## Intent

Replace the upstream ReZygisk WebUI with a single-page vanilla JS app that has
two complete visual themes (Material and MIUIX), a theme switcher in Settings,
and shows ZN modules/companions/HyOS/stealth alongside Zygisk state.

## Constraints

- KernelSU WebView: no build step, no external dependencies; use `exec()` from
  `js/kernelsu.js` for all data and actions.
- `combined/build.py` must replace the upstream `webroot/` tree wholesale,
  including `.sha256` bookkeeping, or the new UI will never ship.
- All data comes from one root-side script `zn_status.sh` that emits JSON.

## Design

- **Shared DOM, two themes.** `:root[data-ui="material"]` and
  `:root[data-ui="miuix"]` define complete token sets (surface, accent, radius,
  type scale). Switcher in Settings writes `/ReZygisk/ui_mode` to localStorage.
- **Material:** M3 Expressive-inspired — tinted surfaces, 28px cards, large
  display status line, expressive accent pill; Poppins for display, system-ui
  for body.
- **MIUIX:** HyperOS-inspired — light neutral surface, Xiaomi blue accent,
  14px radius, dense rows with leading icon, segmented theme control.
- **Layout:** top app bar with title + refresh; bottom nav (Home, Modules,
  Actions, Settings). Home = status hero (monitor, zygote, ZN loader, HyOS,
  companion, stealth LKM) + device info. Modules = two sections: Zygisk modules
  and ZN modules (with declared targets and companion badge). Actions = monitor
  start/stop/pause plus LKM unload/reload. Settings = theme segmented switch,
  fullscreen, system font, module flags.

## Verification

1. `python3 test_build.py` passes with new webroot packaged.
2. Install and open WebUI on device; check both themes and ZN module list.
