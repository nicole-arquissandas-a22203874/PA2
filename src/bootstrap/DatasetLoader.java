package bootstrap;

import model.Employee;

import java.io.*;
import java.util.*;

public class DatasetLoader {
    public static List<Employee> load(String path) throws IOException {
        List<Employee> list = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(path))) {
            br.readLine();
            String line;
            while ((line = br.readLine())!=null) {
                line = line.trim();
                if (line.isEmpty()) continue;
                String[] f = line.split(",", -1);
                if (f.length < 16) continue;
                Employee e = new Employee();
                e.employeeID = f[0].trim();
                e.firstName = f[1].trim();
                e.lastName = f[2].trim();
                e.fullName = f[3].trim();
                e.dateOfBirth = f[4].trim();
                e.age = Integer.parseInt(f[5].trim());
                e.email = f[6].trim();
                e.contactPhone = f[7].trim();
                e.personalPhone = f[8].trim();
                e.jobTitle = f[9].trim();
                e.departmentID = f[10].trim();
                e.hireDate = f[11].trim();
                e.employmentType = f[12].trim();
                e.salary = Long.parseLong(f[13].trim());
                e.salaryBand = f[14].trim();
                e.bonusEligible = f[15].trim().equalsIgnoreCase("Yes");
                list.add(e);
            }
        }
        System.out.println("[Loader] " + list.size() + " records loaded from " + path);
        return list;
    }
}
