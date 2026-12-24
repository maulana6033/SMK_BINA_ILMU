package com.uangkas.xotkp;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.JavascriptInterface;
import java.net.URLEncoder;
import android.webkit.WebChromeClient;
import android.webkit.ConsoleMessage;
import android.view.ViewGroup;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceError;
import android.widget.Toast;

public class MainActivity extends Activity {
    private WebView webView;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);

        webView = new WebView(this);
        webView.setLayoutParams(new ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        ));

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(true);
        settings.setJavaScriptCanOpenWindowsAutomatically(true);
        settings.setSupportMultipleWindows(false);
        settings.setLoadsImagesAutomatically(true);

        // Required so alert()/confirm() feedback from the login form is visible in APK.
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onConsoleMessage(ConsoleMessage message) {
                android.util.Log.d("UangKasWeb", message.message()
                    + " -- line " + message.lineNumber());
                return true;
            }
        });

        webView.addJavascriptInterface(new WhatsAppBridge(), "Android");

        webView.setWebViewClient(new WebViewClient() {
            private boolean openExternal(String url) {
                if (url == null) return false;
                String lower = url.toLowerCase();
                if (lower.startsWith("https://wa.me/")
                    || lower.startsWith("http://wa.me/")
                    || lower.startsWith("https://api.whatsapp.com/")
                    || lower.startsWith("whatsapp://")
                    || lower.startsWith("intent://")) {
                    try {
                        Intent intent;
                        if (lower.startsWith("intent://")) {
                            intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);
                            if (intent.resolveActivity(getPackageManager()) != null) {
                                startActivity(intent);
                                return true;
                            }
                            String fallback = intent.getStringExtra("browser_fallback_url");
                            if (fallback != null) {
                                viewLoadFallback(fallback);
                                return true;
                            }
                        } else {
                            intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                            startActivity(intent);
                            return true;
                        }
                    } catch (Exception e) {
                        Toast.makeText(MainActivity.this,
                            "WhatsApp tidak dapat dibuka. Pastikan WhatsApp tersedia.",
                            Toast.LENGTH_LONG).show();
                        return true;
                    }
                }
                return false;
            }

            private void viewLoadFallback(String url) {
                if (webView != null) webView.loadUrl(url);
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return openExternal(request.getUrl().toString());
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return openExternal(url);
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request,
                                        WebResourceError error) {
                super.onReceivedError(view, request, error);
                if (request.isForMainFrame()) {
                    Toast.makeText(MainActivity.this,
                        "Halaman gagal dimuat. Periksa koneksi internet.",
                        Toast.LENGTH_LONG).show();
                }
            }
        });

        setContentView(webView);

        // Pertahankan halaman WebView saat Activity dibuat ulang.
        // localStorage tetap menyimpan sesi login saat halaman perlu dimuat ulang.
        if (state == null || webView.restoreState(state) == null) {
            webView.loadUrl("file:///android_asset/site/index.html");
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        if (webView != null) {
            webView.saveState(outState);
        }
        super.onSaveInstanceState(outState);
    }

    // Jembatan native agar tautan WhatsApp tidak diproses sebagai skema URL oleh WebView.
    public class WhatsAppBridge {
        @JavascriptInterface
        public void openWhatsApp(String phone, String message) {
            runOnUiThread(() -> {
                try {
                    String encoded = URLEncoder.encode(message, "UTF-8");
                    Uri uri = Uri.parse("https://wa.me/" + phone + "?text=" + encoded);
                    Intent intent = new Intent(Intent.ACTION_VIEW, uri);
                    startActivity(intent);
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this,
                        "WhatsApp tidak dapat dibuka. Pastikan WhatsApp tersedia.",
                        Toast.LENGTH_LONG).show();
                }
            });
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) webView.goBack();
        else super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.stopLoading();
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}
