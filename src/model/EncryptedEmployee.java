package model;
public class EncryptedEmployee {
    public String encEmployeeID, encFullName, encFirstName, encLastName;
    public String encEmail, encJobTitle, encDepartmentID, encEmploymentType;
    public String encSalaryBand, encBonusEligible;
    public String encDateOfBirth, encAgeRnd, encContactPhone, encPersonalPhone, encHireDate;
    public long opeAge, opeSalary;
    public String paillierSalary, elgamalSalaryA, elgamalSalaryB, rsaSalary;
    public String hashEmployeeID, hashFullName, hashDepartmentID;
    public String hmacTag, ecdsaSig;
}
