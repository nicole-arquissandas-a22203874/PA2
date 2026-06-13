import bootstrap.Bootstrap;
import client.ClientOperations;
import crypto.ClientKeyStore;
import server.ServerDatabase;

import java.util.*;

public class Main {

    private static final String CSV = "data/Dataset-Emp-Database.csv";
    private static final String KS = "client-keystore.bin";

    public static void main(String[] args) throws Exception {


        ServerDatabase db = new ServerDatabase();
        ClientKeyStore ks;


        java.io.File keystoreFile = new java.io.File(KS);

        if (!keystoreFile.exists()) {
            long t0 = System.currentTimeMillis();
            ks = ClientKeyStore.generate();
            t0 = System.currentTimeMillis();
            Bootstrap.run(CSV, db, ks);
            ks.save(KS);

        } else {

            ks = ClientKeyStore.load(KS);

        }


        Scanner scanner = new Scanner(System.in);
        ClientOperations ops = new ClientOperations(db, ks);

        while (true) {
            printMenu();
            System.out.print("  Your choice: ");
            String input = scanner.nextLine().trim();

            switch (input) {

                case "1": {
                    System.out.print("  Enter Employee ID (ex: EMP1001): ");
                    String id = scanner.nextLine().trim();
                    ops.op1_searchByEmployeeID(id);
                    break;
                }

                case "2": {
                    System.out.print("  Enter Full Name (ex: John Smith): ");
                    String name = scanner.nextLine().trim();
                    ops.op2_searchByFullName(name);
                    break;
                }

                case "3": {
                    ops.op3_orderedBySalary();
                    break;
                }

                case "4": {
                    System.out.print("  Enter Department ID (ex: DPT109): ");
                    String dept = scanner.nextLine().trim();
                    ops.op4_searchByDepartment(dept);
                    break;
                }

                case "5": {
                    ops.op5_highestSalary();
                    break;
                }

                case "6": {
                    System.out.print("  Enter first employee full name: ");
                    String nameA = scanner.nextLine().trim();
                    System.out.print("  Enter second employee full name: ");
                    String nameB = scanner.nextLine().trim();
                    ops.op6_compareSalaries(nameA, nameB);
                    break;
                }

                case "7": {
                    ops.op7_orderedByAge();
                    break;
                }

                case "8": {
                    System.out.print("  Enter EUR to USD exchange rate (ex: 1.085): ");
                    double rate;
                    try {
                        rate = Double.parseDouble(scanner.nextLine().trim());
                    } catch (NumberFormatException e) {
                        System.out.println("  Invalid rate. Enter a number like 1.085");
                        break;
                    }
                    System.out.print("  Enter employee names separated by commas: ");
                    String namesInput = scanner.nextLine().trim();
                    List<String> names = new ArrayList<>();
                    for (String n : namesInput.split(",")) {
                        String trimmed = n.trim();
                        if (!trimmed.isEmpty()) names.add(trimmed);
                    }
                    if (names.isEmpty()) {
                        System.out.println("  No names entered.");
                        break;
                    }
                    ops.op8_salaryInUSD(names, rate);
                    break;
                }

                case "9": {
                    System.out.print("  Enter Department ID (ex: DPT109): ");
                    String dept = scanner.nextLine().trim();
                    ops.op9_departmentPayroll(dept);
                    break;
                }

                case "10": {
                    ops.op10_oldestEmployee();
                    break;
                }

                case "11": {
                    ops.op11_bonusComputation();
                    break;
                }

                case "0": {
                    System.out.println("\n  Closing. Goodbye.");
                    db.close();
                    scanner.close();
                    return;
                }

                default: {
                    System.out.println("  Invalid option. Enter a number between 0 and 11.");
                }
            }
        }
    }

    private static void printMenu() {
        System.out.println("  [1]  Search employee by Employee ID");
        System.out.println("  [2]  Search employee by Full Name");
        System.out.println("  [3]  List all employees ordered by salary");
        System.out.println("  [4]  Search employees by Department");
        System.out.println("  [5]  Find employee with highest salary");
        System.out.println("  [6]  Compare salaries of two employees");
        System.out.println("  [7]  List all employees ordered by age");
        System.out.println("  [8]  Convert salaries to USD");
        System.out.println("  [9]  Total payroll for a department");
        System.out.println("  [10] Find oldest employee");
        System.out.println("  [11] Compute bonuses for eligible employees");
        System.out.println("  [0]  Exit");

    }
}
