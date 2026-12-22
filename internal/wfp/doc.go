// Package wfp installs fespeed's Windows Filtering Platform filters (spec 6.9,
// 6.10): while interception is on, DNS (remote port 53) may leave the machine
// only through the TUN adapter or from fespeed.exe itself, and IPv6 through the
// managed sources is blocked except link-local, multicast and loopback.
//
// The DNS rules decide by the local interface the route picks, not by the
// resolver address. Only off-link destinations follow the /1 routes into the
// TUN, so a query to a resolver that is on-link on a source (the router,
// ZeroTier's DNS inside the LAN) leaves through that source and is blocked,
// like DNS through Radmin or ZeroTier (spec 6.9). dnsproxy answers it only if
// routing sends it to the TUN; the TUN permit covers that as it is.
//
// Everything lives in one dynamic WFP session, so the filters vanish when the
// session is closed or the process dies (fail open, spec 11). The package is
// Windows-only; on other systems it is empty.
package wfp
