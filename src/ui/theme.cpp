#include "ui/theme.h"
#include <QFile>
#include <QPainter>
#include <QPushButton>
#include <QSvgRenderer>

namespace sonda {
namespace {
QIcon makeIcon(const QString& name, const QColor& color, const QColor& active) {
    QSvgRenderer svg(":/icons/" + name + ".svg");
    QIcon icon;
    for (int size : {18, 36, 54}) {
        QPixmap pixmap(size, size);
        pixmap.fill(Qt::transparent);
        QPainter painter(&pixmap);
        svg.render(&painter);
        painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
        painter.fillRect(pixmap.rect(), color);
        painter.end();
        icon.addPixmap(pixmap);
        icon.addPixmap(pixmap, QIcon::Disabled);
        painter.begin(&pixmap);
        painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
        painter.fillRect(pixmap.rect(), active);
        painter.end();
        icon.addPixmap(pixmap, QIcon::Normal, QIcon::On);
    }
    return icon;
}
} // namespace

void applyTheme(QWidget& window, Theme theme) {
    const bool dark = theme == Theme::Dark;
    const QColor accent(dark ? "#65dfab" : "#006842");
    const QColor muted(dark ? "#a4b1bb" : "#4e6069");
    const QColor disabled(dark ? "#79868e" : "#707d83");
    QFile file(":/themes/sonda.qss");
    if (file.open(QIODevice::ReadOnly)) {
        QString style = QString::fromUtf8(file.readAll());
        style.replace("@base", dark ? "#101416" : "#f4f6f7")
            .replace("@panel", dark ? "#171c1f" : "#ffffff")
            .replace("@control", dark ? "#21282c" : "#edf1f3")
            .replace("@alternate", dark ? "#1a2023" : "#f8fafb")
            .replace("@line", dark ? "#30393e" : "#d4dcdf")
            .replace("@hover", dark ? "#293338" : "#e5ebed")
            .replace("@selected", dark ? "#16382e" : "#d8f3e7")
            .replace("@text", dark ? "#e6ecef" : "#192429")
            .replace("@warning", dark ? "#ffc076" : "#934900")
            .replace("@accent", accent.name())
            .replace("@muted", muted.name())
            .replace("@disabled", disabled.name());
        window.setStyleSheet(style);
    }
    for (auto* button : window.findChildren<QPushButton*>()) {
        const auto name = button->property("symbol").toString();
        if (!name.isEmpty()) {
            button->setIcon(makeIcon(
                name, button->property("nav").toBool() && !button->isEnabled() ? disabled : muted,
                accent));
        }
    }
}
} // namespace sonda
