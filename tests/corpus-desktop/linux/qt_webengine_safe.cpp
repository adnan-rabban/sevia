#include <QtGlobal>
void initBrowser() {
  qputenv("QTWEBENGINE_DISABLE_SANDBOX", QByteArray("0")); // keep Chromium sandbox enabled
}
