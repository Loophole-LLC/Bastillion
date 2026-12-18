/**
 * Copyright (C) 2013 Loophole, LLC
 * <p>
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.common.db;

import com.jcraft.jsch.JSchException;
import io.bastillion.common.util.AppConfig;
import io.bastillion.common.util.AuthUtil;
import io.bastillion.manage.db.CertAuthorityDB;
import io.bastillion.manage.db.PrivateKeyDB;
import io.bastillion.manage.model.ApplicationKey;
import io.bastillion.manage.model.Auth;
import io.bastillion.manage.model.CertAuthority;
import io.bastillion.manage.util.DBUtils;
import io.bastillion.manage.util.EncryptionUtil;
import io.bastillion.manage.util.ExternalAuthUtil;
import io.bastillion.manage.util.RefreshAuthKeyUtil;
import io.bastillion.manage.util.KeyManagement;
import io.bastillion.manage.util.PasswordUtil;
import io.bastillion.manage.util.SSHUtil;
import io.bastillion.manage.util.SshCertificateAuth;
import org.apache.commons.configuration2.ex.ConfigurationException;
import org.apache.commons.io.FileUtils;
import org.apache.commons.lang3.RandomStringUtils;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Scanner;

/**
 * Initial startup task.  Creates an H2 DB and generates
 * the system public/private key pair if none exists
 */
@WebServlet(name = "DBInitServlet",
        urlPatterns = {"/config"},
        loadOnStartup = 1)
public class DBInitServlet extends jakarta.servlet.http.HttpServlet {

    private static final Logger log = LoggerFactory.getLogger(DBInitServlet.class);

    /**
     * task init method that created DB and generated public/private keys
     *
     * @param config task config
     */
    public void init(ServletConfig config) throws ServletException {

        super.init(config);

        //check if reset ssh application key is set
        boolean resetSSHKey = "true".equals(AppConfig.getProperty("resetApplicationSSHKey"));

        try {
            ensureDbPassword();

            try (Connection connection = DBUtils.getConn()) {
                boolean freshInstall = isFreshInstall(connection);

                // Settled before the schema exists: if the override is invalid, or the file
                // can't be written, startup stops here and the next start is still a fresh
                // install, rather than leaving a database with no admin anyone can sign in as.
                InitialPassword initialPassword = null;
                if (freshInstall) {
                    initialPassword = chooseInitialPassword(AppConfig.getProperty(ADMIN_INITIAL_PASSWORD),
                            AuthUtil.instanceIdPassword());
                    if (initialPassword.source() == InitialPassword.Source.GENERATED) {
                        writeInitialPasswordFile(AuthUtil.initialPasswordFile(), initialPassword.password());
                    }
                }

                //create or upgrade the schema - see SchemaMigrations
                SchemaMigrations.migrate(connection);

                if (freshInstall) {
                    resetSSHKey = true;
                    insertDefaultAdmin(connection, initialPassword.password());
                    announceInitialPassword(initialPassword);
                }

                generateUserCertAuthority();

                //if reset ssh application key then generate new key
                if (resetSSHKey) {
                    resetApplicationKey(connection);
                }

                warnAboutConfiguration();

                //delete ssh keys
                SSHUtil.deletePvtGenSSHKey();
            }

        } catch (SQLException | ConfigurationException | InterruptedException | IOException | GeneralSecurityException | JSchException | IllegalStateException ex) {
            log.error(ex.toString(), ex);
            throw new ServletException(ex.toString(), ex);
        }

        RefreshAuthKeyUtil.startRefreshAllSystemsTimerTask();
    }

    /**
     * Makes sure the database password is set and stored encrypted: prompts for one on first
     * start (or generates one with -DGEN_DB_PASS=true), and encrypts one left in plain text.
     */
    private static void ensureDbPassword() throws ConfigurationException, GeneralSecurityException {
        //if DB password is empty generate a random
        if (StringUtils.isEmpty(AppConfig.getProperty("dbPassword"))) {
            String dbPassword = null;
            String dbPasswordConfirm = null;
            if (!"true".equals(System.getProperty("GEN_DB_PASS"))) {
                //prompt for password and confirmation
                while (dbPassword == null || !dbPassword.equals(dbPasswordConfirm)) {
                    if (System.console() == null) {
                        Scanner in = new Scanner(System.in);
                        System.out.println("Please enter database password: ");
                        dbPassword = in.nextLine();
                        System.out.println("Please confirm database password: ");
                        dbPasswordConfirm = in.nextLine();
                    } else {
                        dbPassword = new String(System.console().readPassword("Please enter database password: "));
                        dbPasswordConfirm = new String(System.console().readPassword("Please confirm database password: "));
                    }
                    if (!dbPassword.equals(dbPasswordConfirm)) {
                        System.out.println("Passwords do not match");
                    }
                }
            }
            //set password
            if (StringUtils.isNotEmpty(dbPassword)) {
                AppConfig.encryptProperty("dbPassword", dbPassword);
                //if password not set generate a random
            } else {
                System.out.println("Generating random database password");
                AppConfig.encryptProperty("dbPassword", RandomStringUtils.random(32, true, true));
            }
            //else encrypt password if plain-text
        } else if (!AppConfig.isPropertyEncrypted("dbPassword")) {
            AppConfig.encryptProperty("dbPassword", AppConfig.getProperty("dbPassword"));
        }
    }

    /**
     * True when there is no users table yet, i.e. this is the first start against this
     * database. Checked before the migrations run, since they create it.
     */
    private static boolean isFreshInstall(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("select * from information_schema.tables where upper(table_name) = 'USERS' and table_schema='PUBLIC'")) {
            return !rs.next();
        }
    }

    // Property (or ADMIN_INITIAL_PASSWORD environment variable) that sets admin's first
    // password instead of a generated one; read on a fresh install only
    static final String ADMIN_INITIAL_PASSWORD = "adminInitialPassword";

    static final int GENERATED_PASSWORD_LENGTH = 20;
    // No look-alikes (0/O, 1/l/I) and no quotes, backslash, $ or backtick, so it survives
    // being copied from a terminal and pasted into a shell or a form
    private static final String UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final String LOWER = "abcdefghijkmnopqrstuvwxyz";
    private static final String DIGITS = "23456789";
    private static final String SPECIAL = "!@#%^&*-_=+";
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * admin's first password and where it came from.
     */
    record InitialPassword(String password, Source source) {
        enum Source { OVERRIDE, INSTANCE_ID, GENERATED }
    }

    /**
     * Picks admin's first password: the operator's adminInitialPassword if set, else the EC2
     * instance id on the Bastillion AMI, else a random one. There is no fixed default: a
     * well-known password let whoever reached a new install first sign in as Full Access.
     *
     * @throws IllegalStateException if adminInitialPassword is set but not acceptable
     */
    static InitialPassword chooseInitialPassword(String override, String instanceId) {
        if (StringUtils.isNotEmpty(override)) {
            if (AuthUtil.isBootstrapPassword(override) || !PasswordUtil.isValid(override)) {
                throw new IllegalStateException(ADMIN_INITIAL_PASSWORD + " (ADMIN_INITIAL_PASSWORD) is not an "
                        + "acceptable password: it must meet passwordComplexityRegEx (" + PasswordUtil.PASSWORD_REQ_ERROR_MSG
                        + ") and must not be a default password. Fix or unset it and start again.");
            }
            return new InitialPassword(override, InitialPassword.Source.OVERRIDE);
        }
        if (StringUtils.isNotEmpty(instanceId)) {
            return new InitialPassword(instanceId, InitialPassword.Source.INSTANCE_ID);
        }
        return new InitialPassword(generatePassword(), InitialPassword.Source.GENERATED);
    }

    /**
     * @return a random password with at least one character of each class, which meets the
     * default passwordComplexityRegEx (and a stricter custom one, given a few tries)
     */
    static String generatePassword() {
        String password = null;
        for (int attempt = 0; attempt < 100; attempt++) {
            List<Character> chars = new ArrayList<>();
            String all = UPPER + LOWER + DIGITS + SPECIAL;
            for (String set : new String[]{UPPER, LOWER, DIGITS, SPECIAL}) {
                chars.add(set.charAt(RANDOM.nextInt(set.length())));
            }
            while (chars.size() < GENERATED_PASSWORD_LENGTH) {
                chars.add(all.charAt(RANDOM.nextInt(all.length())));
            }
            Collections.shuffle(chars, RANDOM);
            StringBuilder sb = new StringBuilder();
            chars.forEach(sb::append);
            password = sb.toString();
            if (PasswordUtil.isValid(password)) {
                return password;
            }
        }
        // Only reachable with a custom passwordComplexityRegEx this alphabet can't meet. The
        // password still signs in; the forced change then applies the custom rule.
        log.warn("The generated admin password does not meet passwordComplexityRegEx; it must be changed on first login anyway");
        return password;
    }

    /**
     * Writes the generated password to CONFIG_DIR, readable by its owner only, for anyone who
     * missed it on the console (a service, a container). Deleted once the password is changed.
     */
    static void writeInitialPasswordFile(File file, String password) throws IOException {
        Path path = file.toPath();
        Files.deleteIfExists(path);
        try {
            Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException ex) {
            // Not a POSIX file system (Windows): the file inherits the config directory's ACL
            Files.createFile(path);
        }
        Files.writeString(path, password + System.lineSeparator(), StandardCharsets.UTF_8);
    }

    private static void announceInitialPassword(InitialPassword initialPassword) {
        switch (initialPassword.source()) {
            // Console, like the other first-start messages: the log's root level is warn
            case OVERRIDE -> System.out.println("Created the admin account with the password set by "
                    + ADMIN_INITIAL_PASSWORD + " (ADMIN_INITIAL_PASSWORD)");
            case INSTANCE_ID -> System.out.println("Created the admin account with the EC2 instance id as its password;"
                    + " it must be changed on first login");
            case GENERATED -> {
                File file = AuthUtil.initialPasswordFile();
                // Printed to the console only, never through the logger, so no log file
                // appender ever keeps it; the file is there for anyone who missed it
                System.out.println();
                System.out.println("*************************************************************");
                System.out.println("  Bastillion admin account created");
                System.out.println();
                System.out.println("  username: admin");
                System.out.println("  password: " + initialPassword.password());
                System.out.println();
                System.out.println("  Also saved to " + file.getAbsolutePath());
                System.out.println("  You must change it on first login; the file is then deleted.");
                System.out.println("*************************************************************");
                System.out.println();
            }
        }
    }

    /**
     * Creates the admin account a fresh install starts with.
     */
    private static void insertDefaultAdmin(Connection connection, String password)
            throws SQLException, GeneralSecurityException {
        String salt = EncryptionUtil.generateSalt();
        String defaultPassword = EncryptionUtil.hashV2(password, salt);

        //insert default admin user
        try (PreparedStatement pStmt = connection.prepareStatement("insert into users (username, password, user_type, salt) values(?,?,?,?)")) {
            pStmt.setString(1, "admin");
            pStmt.setString(2, defaultPassword);
            pStmt.setString(3, Auth.MANAGER);
            pStmt.setString(4, salt);
            pStmt.execute();
        }
    }

    private static void generateUserCertAuthority() throws SQLException, GeneralSecurityException, IOException {
        // Generated whether or not certificate authentication is switched on: the public
        // half has to be installed on every managed system as TrustedUserCAKeys before the
        // feature can be enabled, so an operator has to be able to read it first. On its
        // own it grants nothing - nothing trusts this key until a host is told to.
        String caPublicKey = CertAuthorityDB.generateIfAbsent(CertAuthority.USER_CA);
        if (caPublicKey != null) {
            System.out.println("Bastillion Generated SSH User Certificate Authority Key:");
            System.out.println(caPublicKey);
            System.out.println("Install this on managed systems as TrustedUserCAKeys to use "
                    + "certificate authentication (sshCertificateAuth=on).");
        }
    }

    /**
     * Replaces the application SSH key pair with a newly generated one and resets the
     * properties that ask for it.
     */
    private static void resetApplicationKey(Connection connection)
            throws SQLException, ConfigurationException, IOException, GeneralSecurityException,
            InterruptedException, JSchException {
        //delete old key entry
        try (PreparedStatement pStmt = connection.prepareStatement("delete from application_key")) {
            pStmt.execute();
        }

        //generate new key and insert passphrase
        System.out.println("Setting Bastillion SSH public/private key pair");

        //generate application pub/pvt key and get values
        String passphrase = SSHUtil.keyGen();
        String publicKey = SSHUtil.getPublicKey();
        String privateKey = SSHUtil.getPrivateKey();

        //insert new keys
        try (PreparedStatement pStmt = connection.prepareStatement("insert into application_key (public_key, private_key, passphrase) values(?,?,?)")) {
            pStmt.setString(1, publicKey);
            pStmt.setString(2, EncryptionUtil.encrypt(privateKey));
            pStmt.setString(3, EncryptionUtil.encrypt(passphrase));
            pStmt.execute();
        }

        System.out.println("Bastillion Generated Global Public Key:");
        System.out.println(publicKey);

        //set config to default
        AppConfig.updateProperty("publicKey", "");
        AppConfig.updateProperty("privateKey", "");
        AppConfig.updateProperty("defaultSSHPassphrase", "${randomPassphrase}");

        //set to false
        AppConfig.updateProperty("resetApplicationSSHKey", "false");
    }

    /**
     * Startup warnings for settings that are accepted but cannot work as configured, each
     * printed to the console and the error log.
     */
    private static void warnAboutConfiguration() throws SQLException, GeneralSecurityException {
        // keyManagement=off means Bastillion never puts its key on a host, so with
        // certificate authentication also off it has no way to gain access to a system it
        // has not already been let into by hand. Worth saying out loud at startup rather
        // than leaving as a run of failed registrations.
        if (KeyManagement.mode() == KeyManagement.Mode.OFF && !SshCertificateAuth.isEnabled()) {
            warn("WARNING: keyManagement=off and sshCertificateAuth=off. Bastillion "
                    + "will not add its public key to any system, so a system is only reachable if "
                    + "its authorized_keys already contains the application key. Set "
                    + "sshCertificateAuth=on (and install the CA key on each host), or use "
                    + "keyManagement=append.");
        }

        // sshCertificateAuth only works with an Ed25519 application key, and sshKeyType
        // accepts rsa/ecdsa/ed448 too. Without this the mismatch is invisible: issuing
        // fails, connections quietly fall back to plain key authentication and keep
        // working, so nothing looks wrong until somebody wonders why no host ever logs a
        // certificate.
        if (SshCertificateAuth.isEnabled()) {
            ApplicationKey appKey = PrivateKeyDB.getApplicationKey();
            String unsupported = appKey == null ? null
                    : SshCertificateAuth.unsupportedKeyTypeReason(appKey.getPublicKey());
            if (unsupported != null) {
                warn("WARNING: sshCertificateAuth=on. " + unsupported
                        + " Until then every connection silently falls back to plain public "
                        + "key authentication.");
            }
        }

        String userValidityWarning = SshCertificateAuth.excessiveUserValidityWarning();
        if (userValidityWarning != null) {
            System.out.println("WARNING: " + userValidityWarning);
            log.error(userValidityWarning);
        }

        String validityWarning = SshCertificateAuth.excessiveValidityWarning();
        if (validityWarning != null) {
            System.out.println("WARNING: " + validityWarning);
            log.error(validityWarning);
        }

        // An LDAP setup that cannot work - jaasModule naming no jaas.conf entry, or an entry
        // naming a login module class that is not there - otherwise only shows up as
        // every directory user being told they have the wrong password.
        String ldapProblem = ExternalAuthUtil.configurationProblem();
        if (ldapProblem != null) {
            warn("WARNING: LDAP login will fail: " + ldapProblem
                    + ". Until this is fixed only local accounts can sign in.");
        }
    }

    private static void warn(String warning) {
        System.out.println(warning);
        log.error(warning);
    }

}
