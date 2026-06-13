package client;

import bootstrap.Bootstrap;
import crypto.ClientKeyStore;
import crypto.CryptoLib;
import model.EncryptedEmployee;
import server.ServerDatabase;

import java.math.BigInteger;
import java.util.*;

public class ClientOperations {
    private final ServerDatabase db;
    private final ClientKeyStore ks;

    public ClientOperations(ServerDatabase db, ClientKeyStore ks) {
        this.db = db;
        this.ks = ks;
    }

    private Map<String, String> decryptVerify(EncryptedEmployee enc) {
        String can = Bootstrap.canonical(enc);
        if (!CryptoLib.verifyHmac(ks.hmacKey, can, enc.hmacTag)) {
            System.err.println("  [INTEGRITY FAIL]");
            return null;
        }
        if (!CryptoLib.ecdsaVerify(ks.ecdsaPubKey, enc.hmacTag + can, enc.ecdsaSig)) {
            System.err.println("  [AUTH FAIL]");
            return null;
        }
        Map<String, String> m = new LinkedHashMap<>();
        m.put("employeeID",     CryptoLib.decryptDET(ks.detKey, enc.encEmployeeID));
        m.put("fullName",       CryptoLib.decryptDET(ks.detKey, enc.encFullName));
        m.put("email",          CryptoLib.decryptDET(ks.detKey, enc.encEmail));
        m.put("jobTitle",       CryptoLib.decryptDET(ks.detKey, enc.encJobTitle));
        m.put("departmentID",   CryptoLib.decryptDET(ks.detKey, enc.encDepartmentID));
        m.put("employmentType", CryptoLib.decryptDET(ks.detKey, enc.encEmploymentType));
        m.put("salaryBand",     CryptoLib.decryptDET(ks.detKey, enc.encSalaryBand));
        m.put("bonusEligible",  CryptoLib.decryptDET(ks.detKey, enc.encBonusEligible));
        m.put("dateOfBirth",    CryptoLib.decryptRND(ks.rndKey, enc.encDateOfBirth));
        m.put("age",            CryptoLib.decryptRND(ks.rndKey, enc.encAgeRnd));
        m.put("contactPhone",   CryptoLib.decryptRND(ks.rndKey, enc.encContactPhone));
        m.put("hireDate",       CryptoLib.decryptRND(ks.rndKey, enc.encHireDate));
        m.put("salary",         String.valueOf(ks.mopeSalary.decrypt(enc.opeSalary)));
        return m;
    }

    private void printEmployee(Map<String, String> r) {
        if (r == null) { System.out.println("  [integrity/auth failed]"); return; }
        System.out.println("  Employee ID    : " + r.get("employeeID"));
        System.out.println("  Name           : " + r.get("fullName"));
        System.out.println("  Email          : " + r.get("email"));
        System.out.println("  Job Title      : " + r.get("jobTitle"));
        System.out.println("  Department     : " + r.get("departmentID"));
        System.out.println("  Employment Type: " + r.get("employmentType"));
        System.out.println("  Salary Band    : " + r.get("salaryBand"));
        System.out.println("  Bonus Eligible : " + r.get("bonusEligible"));
        System.out.println("  Date of Birth  : " + r.get("dateOfBirth"));
        System.out.println("  Age            : " + r.get("age"));
        System.out.println("  Phone          : " + r.get("contactPhone"));
        System.out.println("  Hire Date      : " + r.get("hireDate"));
        System.out.println("  Salary         : " + r.get("salary") + " EUR");
        System.out.println();
    }

    private void hdr(String title) {
        System.out.println("\n--- " + title + " ---");
    }

    private void latency(long ms) {
        System.out.println("  [latency: " + ms + " ms]");
    }

    // 1:earch by Employee ID
    public void op1_searchByEmployeeID(String empID) throws Exception {
        hdr("Search by Employee ID: " + empID);
        long t0 = System.currentTimeMillis();
        List<EncryptedEmployee> rows = db.findByHashEmployeeID(CryptoLib.hashIndex(ks.hashKey, empID));
        latency(System.currentTimeMillis() - t0);
        if (rows.isEmpty()) { System.out.println("  No employee found with ID: " + empID); return; }
        for (EncryptedEmployee e : rows) printEmployee(decryptVerify(e));
    }

    // 2:search by Full Name
    public void op2_searchByFullName(String name) throws Exception {
        hdr("Search by Name: " + name);
        long t0 = System.currentTimeMillis();
        List<EncryptedEmployee> rows = db.findByHashFullName(CryptoLib.hashIndex(ks.hashKey, name));
        latency(System.currentTimeMillis() - t0);
        if (rows.isEmpty()) { System.out.println("  No employee found with name: " + name); return; }
        for (EncryptedEmployee e : rows) printEmployee(decryptVerify(e));
    }

    // 3:all employees ordered by salary
    public void op3_orderedBySalary() throws Exception {
        hdr("Employees ordered by salary (lowest to highest)");
        long t0 = System.currentTimeMillis();
        List<EncryptedEmployee> rows = db.findAllOrderBySalaryAsc();
        latency(System.currentTimeMillis() - t0);
        int rank = 1;
        for (EncryptedEmployee e : rows) {
            Map<String, String> r = decryptVerify(e);
            if (r != null)
                System.out.println("  " + rank++ + ". " + r.get("fullName") + " (" + r.get("departmentID") + ") - " + r.get("salary") + " EUR");
        }
    }

    // 4:search by Department
    public void op4_searchByDepartment(String deptID) throws Exception {
        hdr("Employees in department: " + deptID);
        long t0 = System.currentTimeMillis();
        List<EncryptedEmployee> rows = db.findByHashDepartmentID(CryptoLib.hashIndex(ks.hashKey, deptID));
        latency(System.currentTimeMillis() - t0);
        if (rows.isEmpty()) { System.out.println("  No employees found in department: " + deptID); return; }
        for (EncryptedEmployee e : rows) {
            Map<String, String> r = decryptVerify(e);
            if (r != null)
                System.out.println("  " + r.get("employeeID") + " - " + r.get("fullName") + " - " + r.get("jobTitle"));
        }
    }

    // 5:employee with highest salary
    public void op5_highestSalary() throws Exception {
        hdr("Employee with the highest salary");
        long t0 = System.currentTimeMillis();
        Optional<EncryptedEmployee> row = db.findMaxSalary();
        latency(System.currentTimeMillis() - t0);
        if (!row.isPresent()) { System.out.println("  No records found."); return; }
        printEmployee(decryptVerify(row.get()));
    }

    // 6:compare salaries of two employees
    public void op6_compareSalaries(String nameA, String nameB) throws Exception {
        hdr("Salary comparison: " + nameA + " vs " + nameB);
        long t0 = System.currentTimeMillis();
        List<EncryptedEmployee> rA = db.findByHashFullName(CryptoLib.hashIndex(ks.hashKey, nameA));
        List<EncryptedEmployee> rB = db.findByHashFullName(CryptoLib.hashIndex(ks.hashKey, nameB));
        latency(System.currentTimeMillis() - t0);
        if (rA.isEmpty()) { System.out.println("  Employee not found: " + nameA); return; }
        if (rB.isEmpty()) { System.out.println("  Employee not found: " + nameB); return; }
        EncryptedEmployee eA = rA.get(0), eB = rB.get(0);
        long sA = ks.mopeSalary.decrypt(eA.opeSalary);
        long sB = ks.mopeSalary.decrypt(eB.opeSalary);
        int cmp = Long.compare(eA.opeSalary, eB.opeSalary);
        System.out.println("  " + nameA + ": " + sA + " EUR");
        System.out.println("  " + nameB + ": " + sB + " EUR");
        if      (cmp > 0) System.out.println("  Result: " + nameA + " earns more.");
        else if (cmp < 0) System.out.println("  Result: " + nameB + " earns more.");
        else               System.out.println("  Result: Both have the same salary.");
    }

    // 7:all employees ordered by age
    public void op7_orderedByAge() throws Exception {
        hdr("Employees ordered by age (youngest to oldest)");
        long t0 = System.currentTimeMillis();
        List<EncryptedEmployee> rows = db.findAllOrderByAgeAsc();
        latency(System.currentTimeMillis() - t0);
        int rank = 1;
        for (EncryptedEmployee e : rows) {
            Map<String, String> r = decryptVerify(e);
            if (r != null)
                System.out.println("  " + rank++ + ". " + r.get("fullName") + " - Age: " + r.get("age"));
        }
    }

    // 8:convert salary to USD using RSA homomorphic multiplication
    public void op8_salaryInUSD(List<String> names, double rate) throws Exception {
        hdr("Salary in USD (rate: " + rate + ")");
        long t0 = System.currentTimeMillis();
        long rateNum = Math.round(rate * 10_000);
        BigInteger encRate = CryptoLib.rsaEncrypt(rateNum, ks.rsaPub());
        for (String name : names) {
            List<EncryptedEmployee> rows = db.findByHashFullName(CryptoLib.hashIndex(ks.hashKey, name));
            if (rows.isEmpty()) { System.out.println("  " + name + ": not found"); continue; }
            EncryptedEmployee enc = rows.get(0);
            BigInteger encSal  = new BigInteger(enc.rsaSalary, 16);
            BigInteger encProd = CryptoLib.rsaMulCiphertexts(encSal, encRate, ks.rsaPub());
            BigInteger prod    = CryptoLib.rsaDecrypt(encProd, ks.rsaPriv());
            double usd = prod.doubleValue() / 10_000.0;
            long   eur = ks.mopeSalary.decrypt(enc.opeSalary);
            System.out.println("  " + name + ": " + eur + " EUR = " + String.format("%.2f", usd) + " USD");
        }
        latency(System.currentTimeMillis() - t0);
    }

    // 9:total payroll for a department using Paillier additive homomorphism
    public void op9_departmentPayroll(String deptID) throws Exception {
        hdr("Total payroll for department: " + deptID);
        long t0 = System.currentTimeMillis();
        List<EncryptedEmployee> rows = db.findByHashDepartmentID(CryptoLib.hashIndex(ks.hashKey, deptID));
        if (rows.isEmpty()) { System.out.println("  No employees found."); return; }
        BigInteger encSum = CryptoLib.paillierEncrypt(0L, ks.paillierPrivKey.pub);
        for (EncryptedEmployee enc : rows)
            encSum = CryptoLib.paillierAdd(encSum, new BigInteger(enc.paillierSalary, 16), ks.paillierPrivKey.pub);
        BigInteger total = CryptoLib.paillierDecrypt(encSum, ks.paillierPrivKey);
        latency(System.currentTimeMillis() - t0);
        System.out.println("  Department: " + deptID);
        System.out.println("  Number of employees: " + rows.size());
        System.out.println("  Total payroll: " + total + " EUR");
        System.out.println();
        for (EncryptedEmployee enc : rows) {
            Map<String, String> r = decryptVerify(enc);
            if (r != null)
                System.out.println("  " + r.get("fullName") + ": " + r.get("salary") + " EUR");
        }
    }

    // 10:find the oldest employee
    public void op10_oldestEmployee() throws Exception {
        hdr("Oldest employee");
        long t0 = System.currentTimeMillis();
        Optional<EncryptedEmployee> row = db.findMaxAge();
        latency(System.currentTimeMillis() - t0);
        if (!row.isPresent()) { System.out.println("  No records found."); return; }
        printEmployee(decryptVerify(row.get()));
    }

    // 11:compute 25% bonus for eligible employees using Paillier
    public void op11_bonusComputation() throws Exception {
        hdr("Bonus computation (25%) for eligible employees");
        long t0 = System.currentTimeMillis();
        String encTrue = CryptoLib.encryptDET(ks.detKey, "true");
        List<EncryptedEmployee> all = db.findAll();
        for (EncryptedEmployee enc : all) {
            if (!enc.encBonusEligible.equals(encTrue)) continue;
            BigInteger encSal = new BigInteger(enc.paillierSalary, 16);
            BigInteger encB25 = CryptoLib.paillierMulScalar(encSal, 25L, ks.paillierPrivKey.pub);
            long bonus = CryptoLib.paillierDecrypt(encB25, ks.paillierPrivKey).longValue() / 100;
            Map<String, String> r = decryptVerify(enc);
            if (r != null)
                System.out.println("  " + r.get("fullName") + " - Salary: " + r.get("salary") + " EUR - Bonus: " + bonus + " EUR");
        }
        latency(System.currentTimeMillis() - t0);
    }
}
