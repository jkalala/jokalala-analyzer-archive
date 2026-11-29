                                   
                                                                     
                                                                  
                                          
  
  
               
                                      
                                                       
                                 
                
                                                         
                                                 
                                                                                                                                              
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

public class CWE134_Uncontrolled_Format_String__Property_printf_71a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data;

                                           
                                                              
        data = System.getProperty("user.home");

        (new CWE134_Uncontrolled_Format_String__Property_printf_71b()).opaSink((Object)data  );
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

        (new CWE134_Uncontrolled_Format_String__Property_printf_71b()).opbG2BSink((Object)data  );
    }

                                                
    private void opbB2G() throws Throwable
    {
        String data;

                                           
                                                              
        data = System.getProperty("user.home");

        (new CWE134_Uncontrolled_Format_String__Property_printf_71b()).opbB2GSink((Object)data  );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
