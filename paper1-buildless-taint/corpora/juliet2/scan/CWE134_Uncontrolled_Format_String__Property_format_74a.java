                                   
                                                                     
                                                                  
                                          
  
  
               
                                      
                                                       
                                 
                
                                                            
                                                           
                                                                                                                                
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;
import java.util.HashMap;

public class CWE134_Uncontrolled_Format_String__Property_format_74a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data;

                                           
                                                              
        data = System.getProperty("user.home");

        HashMap<Integer,String> dataHashMap = new HashMap<Integer,String>();
        dataHashMap.put(0, data);
        dataHashMap.put(1, data);
        dataHashMap.put(2, data);
        (new CWE134_Uncontrolled_Format_String__Property_format_74b()).opaSink(dataHashMap  );
    }

    public void opb() throws Throwable
    {
        opbG2B();
        opbB2G();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data;

                                         
        data = "foo";

        HashMap<Integer,String> dataHashMap = new HashMap<Integer,String>();
        dataHashMap.put(0, data);
        dataHashMap.put(1, data);
        dataHashMap.put(2, data);
        (new CWE134_Uncontrolled_Format_String__Property_format_74b()).opbG2BSink(dataHashMap  );
    }

                                                
    private void opbB2G() throws Throwable
    {
        String data;

                                           
                                                              
        data = System.getProperty("user.home");

        HashMap<Integer,String> dataHashMap = new HashMap<Integer,String>();
        dataHashMap.put(0, data);
        dataHashMap.put(1, data);
        dataHashMap.put(2, data);
        (new CWE134_Uncontrolled_Format_String__Property_format_74b()).opbB2GSink(dataHashMap  );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
