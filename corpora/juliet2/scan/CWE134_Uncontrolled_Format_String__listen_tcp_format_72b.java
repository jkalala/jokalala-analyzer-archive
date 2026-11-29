                                   
                                                                       
                                                                  
                                          
  
  
               
                                      
                                                                   
                                 
                
                                                            
                                                           
                                                                                                                               
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;
import java.util.Vector;

public class CWE134_Uncontrolled_Format_String__listen_tcp_format_72b
{
    public void opaSink(Vector<String> dataVector ) throws Throwable
    {
        String data = dataVector.remove(2);

        if (data != null)
        {
                                                                
            System.out.format(data);
        }

    }

                                                
    public void opbG2BSink(Vector<String> dataVector ) throws Throwable
    {
        String data = dataVector.remove(2);

        if (data != null)
        {
                                                                
            System.out.format(data);
        }

    }

                                                
    public void opbB2GSink(Vector<String> dataVector ) throws Throwable
    {
        String data = dataVector.remove(2);

        if (data != null)
        {
                                                           
            System.out.format("%s%n", data);
        }

    }
}
