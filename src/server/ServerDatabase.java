package server;

import model.EncryptedEmployee;
import java.sql.*;
import java.util.*;


public class ServerDatabase {

    private static final String T = DatabaseConfig.TABLE;

    // PostgreSQL DDL — uses SERIAL for auto-increment, TEXT for everything else
    private static final String DDL =
        "CREATE TABLE IF NOT EXISTS " + T + " (" +
        "id                  SERIAL PRIMARY KEY," +
        // Det fields (aes-256/CTR)
        "enc_employee_id     TEXT        NOT NULL," +
        "enc_full_name       TEXT        NOT NULL," +
        "enc_first_name      TEXT        NOT NULL," +
        "enc_last_name       TEXT        NOT NULL," +
        "enc_email           TEXT        NOT NULL," +
        "enc_job_title       TEXT        NOT NULL," +
        "enc_department_id   TEXT        NOT NULL," +
        "enc_employment_type TEXT        NOT NULL," +
        "enc_salary_band     TEXT        NOT NULL," +
        "enc_bonus_eligible  TEXT        NOT NULL," +
        // RND fields (aes-256/GCM  iv||ct+Tag)
        "enc_date_of_birth   TEXT        NOT NULL," +
        "enc_age_rnd         TEXT        NOT NULL," +
        "enc_contact_phone   TEXT        NOT NULL," +
        "enc_personal_phone  TEXT        NOT NULL," +
        "enc_hire_date       TEXT        NOT NULL," +
        // OPE ciphertexts
        "ope_age             BIGINT      NOT NULL," +
        "ope_salary          BIGINT      NOT NULL," +
        // Homomorphic salary ciphertexts
        "paillier_salary     TEXT        NOT NULL," +
        "elgamal_salary_a    TEXT        NOT NULL," +
        "elgamal_salary_b    TEXT        NOT NULL," +
        "rsa_salary          TEXT        NOT NULL," +
        // SHA-256 hash indices
        "hash_employee_id    VARCHAR(64) NOT NULL," +
        "hash_full_name      VARCHAR(64) NOT NULL," +
        "hash_department_id  VARCHAR(64) NOT NULL," +
        // Integrity + authenticity
        "hmac_tag            VARCHAR(64) NOT NULL," +
        "ecdsa_sig           TEXT        NOT NULL" +
        ")";


    private static final String[] INDEXES = {
        "CREATE INDEX IF NOT EXISTS idx_emp  ON " + T + " (hash_employee_id)",
        "CREATE INDEX IF NOT EXISTS idx_name ON " + T + " (hash_full_name)",
        "CREATE INDEX IF NOT EXISTS idx_dept ON " + T + " (hash_department_id)",
        "CREATE INDEX IF NOT EXISTS idx_sal  ON " + T + " (ope_salary)",
        "CREATE INDEX IF NOT EXISTS idx_age  ON " + T + " (ope_age)"
    };

    private static final String INSERT =
        "INSERT INTO " + T + " (" +
        "enc_employee_id, enc_full_name, enc_first_name, enc_last_name," +
        "enc_email, enc_job_title, enc_department_id, enc_employment_type," +
        "enc_salary_band, enc_bonus_eligible," +
        "enc_date_of_birth, enc_age_rnd, enc_contact_phone, enc_personal_phone, enc_hire_date," +
        "ope_age, ope_salary," +
        "paillier_salary, elgamal_salary_a, elgamal_salary_b, rsa_salary," +
        "hash_employee_id, hash_full_name, hash_department_id," +
        "hmac_tag, ecdsa_sig" +
        ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

    private final Connection conn;

    public ServerDatabase() throws SQLException {
        // Load the PostgreSQL JDBC driver
        try {
            Class.forName("org.postgresql.Driver");
        }
        catch (ClassNotFoundException e) {
            throw new RuntimeException(e);
        }
        conn = DriverManager.getConnection(
            DatabaseConfig.URL,
            DatabaseConfig.USER,
            DatabaseConfig.PASSWORD);
        conn.setAutoCommit(true);
    }


    public void resetTable() throws SQLException {
        try (Statement s = conn.createStatement()) {
            s.execute("DROP TABLE IF EXISTS " + T);
            s.execute(DDL);
            for (String idx : INDEXES){
                s.execute(idx);
            }
        }
        System.out.println("[DB] Table '" + T + "' reset (DROP + CREATE + INDEX).");
    }

    public void close() throws SQLException {
        if (conn != null) {
            conn.close();
        }
    }

    public void insert(EncryptedEmployee e) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(INSERT)) {
            ps.setString( 1, e.encEmployeeID);
            ps.setString( 2, e.encFullName);
            ps.setString( 3, e.encFirstName);
            ps.setString( 4, e.encLastName);
            ps.setString( 5, e.encEmail);
            ps.setString( 6, e.encJobTitle);
            ps.setString( 7, e.encDepartmentID);
            ps.setString( 8, e.encEmploymentType);
            ps.setString( 9, e.encSalaryBand);
            ps.setString(10, e.encBonusEligible);
            ps.setString(11, e.encDateOfBirth);
            ps.setString(12, e.encAgeRnd);
            ps.setString(13, e.encContactPhone);
            ps.setString(14, e.encPersonalPhone);
            ps.setString(15, e.encHireDate);
            ps.setLong  (16, e.opeAge);
            ps.setLong  (17, e.opeSalary);
            ps.setString(18, e.paillierSalary);
            ps.setString(19, e.elgamalSalaryA);
            ps.setString(20, e.elgamalSalaryB);
            ps.setString(21, e.rsaSalary);
            ps.setString(22, e.hashEmployeeID);
            ps.setString(23, e.hashFullName);
            ps.setString(24, e.hashDepartmentID);
            ps.setString(25, e.hmacTag);
            ps.setString(26, e.ecdsaSig);
            ps.executeUpdate();
        }
    }

    public int count() throws SQLException {
        try (Statement s = conn.createStatement();
             ResultSet rs = s.executeQuery("SELECT COUNT(*) FROM " + T)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    // equality queries(hash index)
    public List<EncryptedEmployee> findByHashEmployeeID(String token) throws SQLException {
        return q("SELECT * FROM " + T + " WHERE hash_employee_id = ?", token);
    }
    public List<EncryptedEmployee> findByHashFullName(String token) throws SQLException {
        return q("SELECT * FROM " + T + " WHERE hash_full_name = ?", token);
    }
    public List<EncryptedEmployee> findByHashDepartmentID(String token) throws SQLException {
        return q("SELECT * FROM " + T + " WHERE hash_department_id = ?", token);
    }

    // ORDER BY queries
    public List<EncryptedEmployee> findAllOrderBySalaryAsc() throws SQLException {
        return q("SELECT * FROM " + T + " ORDER BY ope_salary ASC");
    }
    public Optional<EncryptedEmployee> findMaxSalary() throws SQLException {
        List<EncryptedEmployee> r = q("SELECT * FROM " + T + " ORDER BY ope_salary DESC LIMIT 1");
        return r.isEmpty() ? Optional.empty() : Optional.of(r.get(0));
    }
    public List<EncryptedEmployee> findAllOrderByAgeAsc() throws SQLException {
        return q("SELECT * FROM " + T + " ORDER BY ope_age ASC");
    }
    public Optional<EncryptedEmployee> findMaxAge() throws SQLException {
        List<EncryptedEmployee> r = q("SELECT * FROM " + T + " ORDER BY ope_age DESC LIMIT 1");
        return r.isEmpty() ? Optional.empty() : Optional.of(r.get(0));
    }


    public List<EncryptedEmployee> findAll() throws SQLException {
        return q("SELECT * FROM " + T);
    }


    private List<EncryptedEmployee> q(String sql, String... params) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) ps.setString(i + 1, params[i]);
            try (ResultSet rs = ps.executeQuery()) {
                List<EncryptedEmployee> list = new ArrayList<>();
                while (rs.next()) list.add(map(rs));
                return list;
            }
        }
    }

    private static EncryptedEmployee map(ResultSet rs) throws SQLException {
        EncryptedEmployee e = new EncryptedEmployee();
        e.encEmployeeID     = rs.getString("enc_employee_id");
        e.encFullName       = rs.getString("enc_full_name");
        e.encFirstName      = rs.getString("enc_first_name");
        e.encLastName       = rs.getString("enc_last_name");
        e.encEmail          = rs.getString("enc_email");
        e.encJobTitle       = rs.getString("enc_job_title");
        e.encDepartmentID   = rs.getString("enc_department_id");
        e.encEmploymentType = rs.getString("enc_employment_type");
        e.encSalaryBand     = rs.getString("enc_salary_band");
        e.encBonusEligible  = rs.getString("enc_bonus_eligible");
        e.encDateOfBirth    = rs.getString("enc_date_of_birth");
        e.encAgeRnd         = rs.getString("enc_age_rnd");
        e.encContactPhone   = rs.getString("enc_contact_phone");
        e.encPersonalPhone  = rs.getString("enc_personal_phone");
        e.encHireDate       = rs.getString("enc_hire_date");
        e.opeAge            = rs.getLong("ope_age");
        e.opeSalary         = rs.getLong("ope_salary");
        e.paillierSalary    = rs.getString("paillier_salary");
        e.elgamalSalaryA    = rs.getString("elgamal_salary_a");
        e.elgamalSalaryB    = rs.getString("elgamal_salary_b");
        e.rsaSalary         = rs.getString("rsa_salary");
        e.hashEmployeeID    = rs.getString("hash_employee_id");
        e.hashFullName      = rs.getString("hash_full_name");
        e.hashDepartmentID  = rs.getString("hash_department_id");
        e.hmacTag           = rs.getString("hmac_tag");
        e.ecdsaSig          = rs.getString("ecdsa_sig");
        return e;
    }
}
