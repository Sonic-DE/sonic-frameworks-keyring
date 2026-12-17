/*
    SPDX-FileCopyrightText: 2026 Joseph Crowell <joseph.w.crowell@gmail.com>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include <QObject>

class KSecretD;

namespace Sonic::Ipc {
class Connection;
class Server;
}

class KeyringIpcServer : public QObject {
    Q_OBJECT

public:
    explicit KeyringIpcServer(KSecretD* secretd, QObject* parent = nullptr);

private:
    void handleFrame(Sonic::Ipc::Connection* connection, quint32 type, const QByteArray& payload);

    KSecretD* const m_secretd;
    Sonic::Ipc::Server* const m_server;
};
