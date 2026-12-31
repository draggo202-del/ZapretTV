package io.github.romanvht.byedpi.data

data class Configuration(
    val args: List<String>,
    val host: String,
    val port: Int,
    val dns: String = "",
    val ipv6: Boolean = false,
    val appListType: String = "disable",
    val apps: List<String> = emptyList(),
    // ZapretTV: when true, host:port is an external SOCKS5 proxy (e.g. a PC running zapret/WinDivert)
    // and the local tpws engine is not started.
    val useUpstream: Boolean = false,
)
