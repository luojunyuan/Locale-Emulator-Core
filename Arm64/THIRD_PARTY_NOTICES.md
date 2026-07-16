# Third-party notice

The locale compatibility behavior in `Hook` is adapted from the active LRHook
implementation in Locale Remulator:

- Source: https://github.com/InWILL/Locale_Remulator
- Local source revision used for the port: `e810661b645da95405a09ad38837cea112f1515a`
- License: GNU Lesser General Public License v3.0

The port replaces all Microsoft Detours calls with Locale Emulator Core's own
memory patch implementation. No Detours source, headers, libraries, or runtime
components are included.
