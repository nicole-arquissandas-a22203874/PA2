Setup/Run:
1. to compile evything run this command :
javac -cp lib\postgresql.jar -d out src\Main.java src\model\Employee.java src\model\EncryptedEmployee.java src\crypto\CryptoLib.java src\crypto\ClientKeyStore.java src\server\DatabaseConfig.java src\server\ServerDatabase.java src\bootstrap\DatasetLoader.java src\bootstrap\Bootstrap.java src\client\ClientOperations.java
2. to run the main : java -cp "out;lib\postgresql.jar" Main  

