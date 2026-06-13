package bootstrap;

import crypto.ClientKeyStore;
import crypto.CryptoLib;
import model.Employee;
import model.EncryptedEmployee;
import server.ServerDatabase;
import java.util.List;

public class Bootstrap {

    public static void run(String csvPath, ServerDatabase db, ClientKeyStore ks) throws Exception {
        db.resetTable();
        List<Employee> emps = DatasetLoader.load(csvPath);

        System.out.println("[Bootstrap] Encrypting and uploading " + emps.size() + " records...");

        long[] ns = new long[9];
        long bootstrapStart = System.currentTimeMillis();

        for (Employee emp : emps) {
            long t;
            EncryptedEmployee enc = new EncryptedEmployee();

            // RND - aES/GCM for sensitive fields not used in search
            t = System.nanoTime();
            enc.encDateOfBirth   = CryptoLib.encryptRND(ks.rndKey, emp.dateOfBirth);
            enc.encAgeRnd        = CryptoLib.encryptRND(ks.rndKey, String.valueOf(emp.age));
            enc.encContactPhone  = CryptoLib.encryptRND(ks.rndKey, emp.contactPhone);
            enc.encPersonalPhone = CryptoLib.encryptRND(ks.rndKey, emp.personalPhone);
            enc.encHireDate      = CryptoLib.encryptRND(ks.rndKey, emp.hireDate);
            ns[0] += System.nanoTime() - t;

            // DET - aES/CTR for searchable fields
            t = System.nanoTime();
            enc.encEmployeeID    = CryptoLib.encryptDET(ks.detKey, emp.employeeID);
            enc.encFullName      = CryptoLib.encryptDET(ks.detKey, emp.fullName);
            enc.encFirstName     = CryptoLib.encryptDET(ks.detKey, emp.firstName);
            enc.encLastName      = CryptoLib.encryptDET(ks.detKey, emp.lastName);
            enc.encEmail         = CryptoLib.encryptDET(ks.detKey, emp.email);
            enc.encJobTitle      = CryptoLib.encryptDET(ks.detKey, emp.jobTitle);
            enc.encDepartmentID  = CryptoLib.encryptDET(ks.detKey, emp.departmentID);
            enc.encEmploymentType= CryptoLib.encryptDET(ks.detKey, emp.employmentType);
            enc.encSalaryBand    = CryptoLib.encryptDET(ks.detKey, emp.salaryBand);
            enc.encBonusEligible = CryptoLib.encryptDET(ks.detKey, emp.bonusEligible ? "true" : "false");
            ns[1] += System.nanoTime() - t;

            // hash indices for equality search tokens
            t = System.nanoTime();
            enc.hashEmployeeID   = CryptoLib.hashIndex(ks.hashKey, emp.employeeID);
            enc.hashFullName     = CryptoLib.hashIndex(ks.hashKey, emp.fullName);
            enc.hashDepartmentID = CryptoLib.hashIndex(ks.hashKey, emp.departmentID);
            ns[2] += System.nanoTime() - t;

            // Boldyreva MOPE for order queries
            t = System.nanoTime();
            enc.opeAge    = ks.mopeAge.encrypt(emp.age);
            enc.opeSalary = ks.mopeSalary.encrypt(emp.salary);
            ns[3] += System.nanoTime() - t;

            // Paillier-hom-add for payroll sum and bonus
            t = System.nanoTime();
            enc.paillierSalary = CryptoLib.paillierEncrypt(emp.salary, ks.paillierPrivKey.pub).toString(16);
            ns[4] += System.nanoTime() - t;

            // RSA unpadded-hom-mul for currency conversion
            t = System.nanoTime();
            enc.rsaSalary = CryptoLib.rsaEncrypt(emp.salary, ks.rsaPub()).toString(16);
            ns[5] += System.nanoTime() - t;

            // elGamal-hom-mul alternative
            t = System.nanoTime();
            CryptoLib.ElGamalCiphertext eg = CryptoLib.elgamalEncrypt(emp.salary, ks.elgamalKeyPair);
            enc.elgamalSalaryA = eg.a.toString(16);
            enc.elgamalSalaryB = eg.b.toString(16);
            ns[6] += System.nanoTime() - t;

            // HMAC + ECDSA for integrity and authenticity
            t = System.nanoTime();
            String can = canonical(enc);
            enc.hmacTag = CryptoLib.hmacSHA256(ks.hmacKey, can);
            ns[7] += System.nanoTime() - t;

            t = System.nanoTime();
            enc.ecdsaSig = CryptoLib.ecdsaSign(ks.ecdsaPrivKey, enc.hmacTag + can);
            ns[8] += System.nanoTime() - t;

            db.insert(enc);
        }

        long bootstrapTotal = System.currentTimeMillis() - bootstrapStart;

        System.out.println("[Bootstrap] Done. " + db.count() + " records stored in PostgreSQL.");
        System.out.println();
        System.out.println("Encryption time per algorithm (" + emps.size() + " records):");
        String[] names = {
                "AES/GCM  (RND)",
                "AES/CTR  (DET)",
                "SHA-256 hash",
                "Boldyreva MOPE",
                "Paillier HOM-ADD",
                "RSA HOM-MUL",
                "ElGamal HOM-MUL",
                "HMAC-SHA256",
                "ECDSA P-256"
        };
        for (int i = 0; i < names.length; i++)
            System.out.println("  " + names[i] + ": " + String.format("%.1f", ns[i] / 1e6) + " ms total  (" + String.format("%.2f", ns[i] / 1e6 / emps.size()) + " ms/record)");
        System.out.println("  Total bootstrap time: " + bootstrapTotal + " ms");
    }

    public static String canonical(EncryptedEmployee e) {
        return e.encEmployeeID + "|" + e.encFullName + "|" + e.encDepartmentID + "|" +
                e.opeAge + "|" + e.opeSalary + "|" + e.paillierSalary + "|" +
                e.hashEmployeeID + "|" + e.hashFullName + "|" + e.hashDepartmentID;
    }
}
