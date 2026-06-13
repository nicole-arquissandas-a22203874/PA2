package server;


public class DatabaseConfig {
    public static final String URL      = "jdbc:postgresql://127.0.0.1:5432/company_db";
    public static final String USER     = "postgres";
    public static final String PASSWORD = "postgres";
    public static final String TABLE    = "encrypted_employees";
    private DatabaseConfig() {}
}
