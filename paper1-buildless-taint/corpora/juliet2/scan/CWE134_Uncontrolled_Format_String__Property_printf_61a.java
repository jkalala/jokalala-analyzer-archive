                                   
                                                                     
                                                                  
                                          
  
  
               
                                      
                                                       
                                 
                
                                                         
                                                 
                                                                                                                
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

public class CWE134_Uncontrolled_Format_String__Property_printf_61a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data = (new CWE134_Uncontrolled_Format_String__Property_printf_61b()).opaSource();

        if (data != null)
        {
                                                                
            System.out.printf(data);
        }

    }

    public void opb() throws Throwable
    {
        opbG2B();
        opbB2G();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data = (new CWE134_Uncontrolled_Format_String__Property_printf_61b()).opbG2BSource();

        if (data != null)
        {
                                                                
            System.out.printf(data);
        }

    }

                                                
    private void opbB2G() throws Throwable
    {
        String data = (new CWE134_Uncontrolled_Format_String__Property_printf_61b()).opbB2GSource();

        if (data != null)
        {
                                                           
            System.out.printf("%s%n", data);
        }

    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
