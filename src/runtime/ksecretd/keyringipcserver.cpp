/*
    SPDX-FileCopyrightText: 2026 Joseph Crowell <joseph.w.crowell@gmail.com>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "keyringipcserver.h"

#include "KeyringIpc.h"
#include "ksecretd.h"

#include <Sonic/Ipc/Connection>
#include <Sonic/Ipc/Server>
#include <Sonic/Logging/Log>

namespace Protocol = Sonic::KeyringIpc;

KeyringIpcServer::KeyringIpcServer(KSecretD* secretd, QObject* parent)
    : QObject(parent)
    , m_secretd(secretd)
    , m_server(new Sonic::Ipc::Server(this))
{
    const QString path = Protocol::socketPath();
    if (path.isEmpty()) {
        sonicWarning() << "No safe location for the keyring socket; the keyring can't follow login password changes";
        return;
    }
    connect(m_server, &Sonic::Ipc::Server::newConnection, this, [this](Sonic::Ipc::Connection* connection) {
        connect(connection, &Sonic::Ipc::Connection::frameReceived, this, [this, connection](quint32 type, const QByteArray& payload) {
            handleFrame(connection, type, payload);
        });
    });
    if (!m_server->listen(path, Sonic::Ipc::Server::Access::User, Protocol::ProtocolVersion, Protocol::MaxPayload)) {
        sonicWarning() << "Can't listen on" << path << ":" << m_server->errorString();
    }
}

void KeyringIpcServer::handleFrame(Sonic::Ipc::Connection* connection, quint32 type, const QByteArray& payload)
{
    if (type != Protocol::LoginPasswordChanged) {
        sonicWarning() << "Unknown message" << type << "on the keyring socket";
        return;
    }

    switch (m_secretd->loginPasswordChanged(payload)) {
    case KSecretD::LoginPasswordResult::Changed:
        connection->send(Protocol::KeyringChanged, {});
        break;
    case KSecretD::LoginPasswordResult::OwnPassword:
        connection->send(Protocol::KeyringHasOwnPassword, {});
        break;
    case KSecretD::LoginPasswordResult::NotChanged:
        connection->send(Protocol::KeyringNotChanged, {});
        break;
    }
}

#include "moc_keyringipcserver.cpp"
