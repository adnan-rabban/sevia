#include <QtGlobal>
void initBrowser() {
  qputenv("QTWEBENGINE_DISABLE_SANDBOX", QByteArray("1"));
}
