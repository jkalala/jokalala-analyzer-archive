                                   
                                                                     
                                                                  
                                          
  
  
               
                                      
                                                       
                                 
                
                                                         
                                                 
                                                                                                                
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

public class CWE134_Uncontrolled_Format_String__Property_printf_61b
{
    public String opaSource() throws Throwable
    {
        String data;

                                           
                                                              
        data = System.getProperty("user.home");

        return data;
    }

                                                
    public String opbG2BSource() throws Throwable
    {
        String data;

                                         
        data = "foo";

        return data;
    }

                                                
    public String opbB2GSource() throws Throwable
    {
        String data;

                                           
                                                              
        data = System.getProperty("user.home");

        return data;
    }
}
