/*
    SPDX-FileCopyrightText: 2026 Joseph Crowell <joseph.w.crowell@gmail.com>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include <QString>

#include <Sonic/Ipc/Server>

// Protocol between the keyring service and the Users settings page. Each message is one Sonic IPC
// frame; the payload holds only what is noted next to the message.
namespace Sonic::KeyringIpc {

// Raise on any incompatible change.
inline constexpr quint16 ProtocolVersion = 1;
inline constexpr qint64 MaxPayload = 4096;

enum Message : quint32 {
    LoginPasswordChanged = 1, // client → server: the new login password, UTF-8
    KeyringChanged, // server → client: the keyring now has the new password
    KeyringHasOwnPassword, // server → client: the login password never opened it; left alone
    KeyringNotChanged, // server → client: closed, busy, not known to match, or saving failed
};

// Empty when Sonic IPC finds no safe location.
inline QString socketPath()
{
    return Sonic::Ipc::Server::userSocketPath(QStringLiteral("keyring.sock"));
}

}
