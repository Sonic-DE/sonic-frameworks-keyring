/*
    SPDX-FileCopyrightText: 2026 Joseph Crowell <joseph.w.crowell@gmail.com>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "../KeyringIpc.h"
#include "kwalletbackend.h"

#include <QFile>
#include <QPasswordDigestor>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

#include <Sonic/Ipc/Client>
#include <Sonic/Logging/Log>

#include <csignal>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

SONIC_LOGGING_COMPONENT("org.sonicde.frameworks.keyring.loginpasswordtest")

namespace Protocol = Sonic::KeyringIpc;

static const QString walletName = QStringLiteral("kdewallet");
static const QString folderName = QStringLiteral("Passwords");
static const QString entryName = QStringLiteral("mail");
static const QString secret = QStringLiteral("a stored secret");

// Starts ksecretd as the PAM module does, on a bus of its own so it can't replace the user's.
class LoginPasswordTest : public QObject {
    Q_OBJECT

private Q_SLOTS:
    void init();
    void cleanup();

    void followsTheLoginPassword();
    void leavesAnOwnPasswordAlone();
    void keepsTheOldPasswordWhenSavingFails();

private:
    void createWallet(const QByteArray& password);
    QByteArray loginHash(const QByteArray& password);
    void login(const QByteArray& password);
    void stopService();
    quint32 changeLoginPassword(const QByteArray& password);
    bool opensWith(const QByteArray& password);
    bool opensAtLoginWith(const QByteArray& password);
    bool hasSecret(KWallet::Backend& wallet);

    std::unique_ptr<QTemporaryDir> m_dir;
    std::unique_ptr<QProcess> m_service;
};

void LoginPasswordTest::init()
{
    m_dir = std::make_unique<QTemporaryDir>();
    QVERIFY(m_dir->isValid());
    const auto setDir = [this](const char* variable, const QString& name) {
        const QString path = m_dir->filePath(name);
        QVERIFY(QDir().mkpath(path));
        QVERIFY(QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        qputenv(variable, QFile::encodeName(path));
    };
    setDir("HOME", QStringLiteral("home"));
    setDir("XDG_DATA_HOME", QStringLiteral("data"));
    setDir("XDG_CONFIG_HOME", QStringLiteral("config"));
    setDir("XDG_CACHE_HOME", QStringLiteral("cache"));
    setDir("XDG_STATE_HOME", QStringLiteral("state"));
    setDir("XDG_RUNTIME_DIR", QStringLiteral("run"));

    QFile config(m_dir->filePath(QStringLiteral("config/kwalletrc")));
    QVERIFY(config.open(QIODevice::WriteOnly));
    config.write("[Wallet]\nLaunch Manager=false\nFirst Use=false\n");
}

void LoginPasswordTest::cleanup()
{
    stopService();
    m_dir.reset();
}

void LoginPasswordTest::createWallet(const QByteArray& password)
{
    KWallet::Backend wallet(walletName);
    wallet.setCipherType(KWallet::BACKEND_CIPHER_BLOWFISH);
    QCOMPARE(wallet.open(password), 0);
    wallet.createFolder(folderName);
    wallet.setFolder(folderName);
    KWallet::Entry entry;
    entry.setKey(entryName);
    entry.setValue(secret);
    entry.setType(KWallet::Wallet::Password);
    wallet.writeEntry(&entry);
    QCOMPARE(wallet.close(true), 0);
}

// Derived with Qt instead of the backend's own code, as pam_kwallet5 derives it independently too.
QByteArray LoginPasswordTest::loginHash(const QByteArray& password)
{
    QFile salt(KWallet::Backend::getSaveLocation() + QStringLiteral("/kdewallet.salt"));
    if (!salt.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha512, password, salt.readAll(), PBKDF2_SHA512_ITERATIONS, PBKDF2_SHA512_KEYSIZE);
}

void LoginPasswordTest::login(const QByteArray& password)
{
    const QByteArray hash = loginHash(password);
    QCOMPARE(hash.size(), PBKDF2_SHA512_KEYSIZE);

    int hashPipe[2];
    QCOMPARE(pipe(hashPipe), 0);
    const QByteArray socketPath = QFile::encodeName(m_dir->filePath(QStringLiteral("run/env.socket")));
    sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    QVERIFY(size_t(socketPath.size()) < sizeof(address.sun_path));
    memcpy(address.sun_path, socketPath.constData(), socketPath.size());
    const int environmentSocket = socket(AF_UNIX, SOCK_STREAM, 0);
    QCOMPARE(bind(environmentSocket, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    QCOMPARE(listen(environmentSocket, 1), 0);

    QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("PAM_KWALLET5_LOGIN"), QFile::decodeName(socketPath));
    environment.insert(QStringLiteral("QT_QPA_PLATFORM"), QStringLiteral("offscreen"));
    environment.insert(QStringLiteral("DBUS_SYSTEM_BUS_ADDRESS"), QStringLiteral("unix:path=/nonexistent"));
    environment.remove(QStringLiteral("DISPLAY"));
    environment.remove(QStringLiteral("WAYLAND_DISPLAY"));

    m_service = std::make_unique<QProcess>();
    m_service->setProcessChannelMode(QProcess::ForwardedChannels);
    m_service->setProcessEnvironment(environment);
    m_service->setChildProcessModifier([] {
        setsid(); // so that stopService() reaches ksecretd too
    });
    m_service->start(QStringLiteral(DBUS_RUN_SESSION),
        {QStringLiteral("--"),
            QStringLiteral(KSECRETD),
            QStringLiteral("--pam-login"),
            QString::number(hashPipe[0]),
            QString::number(environmentSocket)});
    QVERIFY(m_service->waitForStarted());

    QCOMPARE(write(hashPipe[1], hash.constData(), hash.size()), ssize_t(hash.size()));
    close(hashPipe[0]);
    close(hashPipe[1]);
    const int client = socket(AF_UNIX, SOCK_STREAM, 0);
    QCOMPARE(::connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    close(client);
    close(environmentSocket);

    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(Protocol::socketPath()), 20000);
}

void LoginPasswordTest::stopService()
{
    if (!m_service) {
        return;
    }
    if (m_service->state() != QProcess::NotRunning) {
        kill(-pid_t(m_service->processId()), SIGKILL);
        m_service->waitForFinished();
    }
    m_service.reset();
}

quint32 LoginPasswordTest::changeLoginPassword(const QByteArray& password)
{
    QString error;
    const auto reply = Sonic::Ipc::Client::request(Protocol::socketPath(),
        Protocol::LoginPasswordChanged,
        password,
        Protocol::ProtocolVersion,
        20000,
        &error,
        Protocol::MaxPayload);
    if (!reply) {
        sonicWarning() << "No reply from ksecretd:" << error;
        return 0;
    }
    return reply->type;
}

bool LoginPasswordTest::hasSecret(KWallet::Backend& wallet)
{
    wallet.setFolder(folderName);
    KWallet::Entry* entry = wallet.readEntry(entryName);
    return entry && entry->password() == secret;
}

bool LoginPasswordTest::opensWith(const QByteArray& password)
{
    KWallet::Backend wallet(walletName);
    return wallet.open(password) == 0 && hasSecret(wallet);
}

bool LoginPasswordTest::opensAtLoginWith(const QByteArray& password)
{
    KWallet::Backend wallet(walletName);
    return wallet.openPreHashed(loginHash(password)) == 0 && hasSecret(wallet);
}

void LoginPasswordTest::followsTheLoginPassword()
{
    createWallet("old password");
    login("old password");
    QCOMPARE(changeLoginPassword("new password"), quint32(Protocol::KeyringChanged));
    QVERIFY(opensWith("new password"));
    QVERIFY(opensAtLoginWith("new password"));
    QVERIFY(!opensWith("old password"));

    // A second change in the same session follows as well.
    QCOMPARE(changeLoginPassword("newer password"), quint32(Protocol::KeyringChanged));
    QVERIFY(opensAtLoginWith("newer password"));
}

void LoginPasswordTest::leavesAnOwnPasswordAlone()
{
    createWallet("own password");
    login("login password");
    QCOMPARE(changeLoginPassword("new password"), quint32(Protocol::KeyringHasOwnPassword));
    QVERIFY(opensWith("own password"));
}

void LoginPasswordTest::keepsTheOldPasswordWhenSavingFails()
{
    if (geteuid() == 0) {
        QSKIP("root can write to a read-only folder");
    }
    createWallet("old password");
    login("old password");

    const QString folder = KWallet::Backend::getSaveLocation();
    QVERIFY(QFile::setPermissions(folder, QFile::ReadOwner | QFile::ExeOwner));
    const quint32 failed = changeLoginPassword("new password");
    QVERIFY(QFile::setPermissions(folder, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QCOMPARE(failed, quint32(Protocol::KeyringNotChanged));
    QVERIFY(opensAtLoginWith("old password"));

    QCOMPARE(changeLoginPassword("new password"), quint32(Protocol::KeyringChanged));
    QVERIFY(opensAtLoginWith("new password"));
}

QTEST_GUILESS_MAIN(LoginPasswordTest)

#include "loginpasswordtest.moc"
