                                   
                                                                     
                                                                  
                                          
  
  
               
                                      
                                                
                                 
                
                                                         
                                                 
                                                                                                                                                
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

public class CWE134_Uncontrolled_Format_String__database_printf_68b
{
    public void opaSink() throws Throwable
    {
        String data = CWE134_Uncontrolled_Format_String__database_printf_68a.data;

        if (data != null)
        {
                                                                
            System.out.printf(data);
        }

    }

                                                
    public void opbG2BSink() throws Throwable
    {
        String data = CWE134_Uncontrolled_Format_String__database_printf_68a.data;

        if (data != null)
        {
                                                                
            System.out.printf(data);
        }

    }

                                                
    public void opbB2GSink() throws Throwable
    {
        String data = CWE134_Uncontrolled_Format_String__database_printf_68a.data;

        if (data != null)
        {
                                                           
            System.out.printf("%s%n", data);
        }

    }
}
