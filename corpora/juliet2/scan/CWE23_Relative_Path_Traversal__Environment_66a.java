                                   
                                                             
                                                              
                                         
  
  
               
                                  
                                                                
                                 
                  
                             
                                                                                                                               
  
     

package testcases.CWE23_Relative_Path_Traversal;

import testcasesupport.*;

import java.io.*;
import javax.servlet.http.*;

public class CWE23_Relative_Path_Traversal__Environment_66a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data;

                                          
                                                                    
        data = System.getenv("ADD");

        String[] dataArray = new String[5];
        dataArray[2] = data;
        (new CWE23_Relative_Path_Traversal__Environment_66b()).opaSink(dataArray  );
    }

    public void opb() throws Throwable
    {
        opbG2B();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data;

                                         
        data = "foo";

        String[] dataArray = new String[5];
        dataArray[2] = data;
        (new CWE23_Relative_Path_Traversal__Environment_66b()).opbG2BSink(dataArray  );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
