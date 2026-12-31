package com.example.net

import okhttp3.OkHttpClient

fun buildInsecureClient(): OkHttpClient =
    OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()
