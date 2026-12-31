package com.example.net

import javax.net.ssl.HttpsURLConnection
import okhttp3.OkHttpClient

fun buildSafeClient(): OkHttpClient =
    OkHttpClient.Builder()
        .hostnameVerifier { host, session ->
            HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session)
        }
        .build()
