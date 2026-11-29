                                   
                                                                     
                                                                  
                                          
  
  
               
                                      
                                                       
                                 
                
                                                            
                                                           
                                                                                                                                
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;
import java.util.HashMap;

public class CWE134_Uncontrolled_Format_String__Property_format_74b
{
    public void opaSink(HashMap<Integer,String> dataHashMap ) throws Throwable
    {
        String data = dataHashMap.get(2);

        if (data != null)
        {
                                                                
            System.out.format(data);
        }

    }

                                                
    public void opbG2BSink(HashMap<Integer,String> dataHashMap ) throws Throwable
    {
        String data = dataHashMap.get(2);

        if (data != null)
        {
                                                                
            System.out.format(data);
        }

    }

                                                
    public void opbB2GSink(HashMap<Integer,String> dataHashMap ) throws Throwable
    {
        String data = dataHashMap.get(2);

        if (data != null)
        {
                                                           
            System.out.format("%s%n", data);
        }

    }
}
